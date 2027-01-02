// Stage 53A Wave 5 (`CP-210b`): Layer-1 3-Bar RSI, Shadow-Mode 3-Variant MDL Consultant Bench,
// Two-Phase `PRE`/`POST` Anti-Hindsight `CompactMmr` Sealing (`.gfork/episodes.roots.jsonl`),
// 4-Action Self-Simplifying Harness (Kill/LOO-Prune/Ratchet/Graduate), `leaderboard` & `ask` Decision Cards,
// and CROWN Non-Forgetting Human `teach:` Anchors (`0%` blocking / `0%` soundness trust!).
namespace gfork_mem;

import std, os, fs, json, blake3, math, gfork_opt;
import mem_store, sdlc;

// 8 SDLC GEPA blame bits -> `mem_promote_perf_lesson` 3-Bar Anti-Overfit graduation (Layer-0 frozen!).
const BLAME_CONFORMANCE: u32 = 1;
const BLAME_BIDI_CAP:    u32 = 2;
const BLAME_UNSLOP:      u32 = 4;
const BLAME_VERDICT:     u32 = 8;
const BLAME_TLA:         u32 = 16;
const BLAME_METAL:       u32 = 32;
const BLAME_MUTANT:      u32 = 64;
const BLAME_SPEC_DRIFT:  u32 = 128;
const META_FEAT_SCHEMA_VER: i32 = 2;
// `54A-META-PERFORMATIVE-MULTICAL-DTACI` (Efthymiou et al. NeurIPS 2025 Strategic Opacity):
// Mask out gameable non-causal proxy features (`bpl` bit 0, `cnb` bit 1) from printed `attr=`;
// print ONLY causal effort/domain signals (`churn`, `cpp`, `sec`, `tla`, `gpu`, `prior_fail`)!
const CAUSAL_ATTR_MASK: u32 = 0xFC;
const IPS_MAX_WEIGHT: f64 = 10.0;

// 1. `KOLMO-UNSLOP` (`16 B`, blind-OOD E-MDL winner: `bits_per_loc`, `cond_new_bits`, `prior_churn`,
//    AUROC 0.7087 / MagSaviW=45.56; replaces OOD-poison `w_cone` pruned by LOO `-0.093`!)
struct KolmoUnslop16B {
    w_bpl:   f32 = 0.45,
    w_cnb:   f32 = 0.30,
    w_churn: f32 = 0.25,
    bias:    f32 = -0.40,
}

// 2. `SILICON-CROWN` (`68 B` core weights + anchor, 8-feature linear metal/DSB/SIMD consultant + human `teach:` anchor)
struct SiliconCrown68B {
    w:            f32[8] = [0.35, 0.30, 0.25, 0.20, 0.15, 0.10, 0.10, 0.05],
    anchor_w:     f32[8] = [0.35, 0.30, 0.25, 0.20, 0.15, 0.10, 0.10, 0.05],
    bias:         f32    = -0.25,
    anchor_bias:  f32    = -0.25,
    teach_count:  i32    = 0,
    tau_f:        f32    = 1.20, // EXP-FWA1..7 proved Frobenius radius (was 0.50, premature clamp!)
}

// 3. `META-IT` (`12 B`, unfrozen `mi_pre_bits + generic_density + bias` information-theoretic consultant)
struct MetaIt8B {
    w_mi:   f32 = 0.60,
    w_gden: f32 = 0.40,
    bias:   f32 = -0.50,
}

// `54B-META-TUNER`: Layer-M outer-loop hyperparameters & blind-OOD calibration summary.
struct MetaHyperParams {
    lr:               f64 = 0.45,
    l2:               f64 = 0.015,
    w_bound:          f64 = 2.0,
    tau_f:            f64 = 1.20,
    feat_mask:        u32 = 0xFF, // 8-bit LOO feature mask for SiliconCrown / Tactics 1..4
    ville_alpha:      f64 = 0.05,
    ville_min_stalls: i64 = 10,
    hp_rev:           i32 = 1,
}

struct LayerMState {
    hp:                 MetaHyperParams = MetaHyperParams {},
    active_tactic:      i32             = 1,    // 1..5 (`gfork_opt::META_TACTIC_*`)
    tactic_switches:    i64             = 0,
    tactic_pruned_mask: u32             = 0,
    ood_n:              i64             = 0,
    ood_pos:            i64             = 0,
    ood_auroc:          f64             = 0.5,
    ood_brier:          f64             = 0.25,
    ood_ece:            f64             = 0.0,
    ood_max_group_ece:  f64             = 0.0,
    ood_mag_savi:       f64             = 1.0,
    ood_mdl_gain:       f64             = 0.0,
    ood_cal_ok:         bool            = false,
    // `54A-0-META-SIGNAL`: Early-unlocked AnchoredMixView (2-float Fixed-Share Hedge alpha=0.05, eta=0.25)
    // + censored-safe Smith Tier-0 failure rates (`t0_p[6]`) + `merges_since_tune` stale nudge!
    mix_w_adapt:        f32             = 0.50,
    mix_w_frozen:       f32             = 0.50,
    frozen_schema_ver:  i32             = 0,
    frozen_auroc:       f64             = 0.5,
    merges_since_tune:  i64             = 0,
    t0_p:               f32[6]          = [0.08, 0.12, 0.15, 0.25, 0.18, 0.10],
}

// `53A-NN-ALIGN`: Regime signature `(hw_caps, n_scale, primitives_hash)` scoping dropped ideas so
// silicon/scale/primitive shifts trigger automatic revival scans instead of permanent dead-end lockouts!
struct RegimeSig {
    hw_caps:         u64 = 0,
    n_scale:         i64 = 0,
    primitives_hash: u64 = 0,
}

pure fn regime_sig_changed(old_r: RegimeSig, cur_r: RegimeSig) -> bool {
    return old_r.hw_caps != cur_r.hw_caps || old_r.n_scale != cur_r.n_scale ||
           old_r.primitives_hash != cur_r.primitives_hash;
}

pure fn sigmoid_f64(x: f64) -> f64 {
    if !(x == x) { return 0.5; }
    let c = clamp(x, -20.0, 20.0);
    return 1.0 / (1.0 + exp(-c));
}

// Variant A (`53A-KOLMO-FEATS` + `53A-NN-ALIGN`): blind-OOD E-MDL features + `supersession_yield` bonus!
pure fn kolmo_predict(m: const KolmoUnslop16B&, bits_per_loc: f64, cond_new_bits: f64,
                      prior_churn: f64, supersession_yield: f64 = 0.0) -> f64 {
    return sigmoid_f64(m.w_bpl * bits_per_loc + m.w_cnb * cond_new_bits +
                       m.w_churn * prior_churn - 0.15 * max(0.0, supersession_yield) + m.bias);
}

// Variant B (`53A-NN-ALIGN` + `54B-META-TUNER`): metal/DSB/SIMD features + optional LOO `feat_mask`!
pure fn silicon_crown_predict_masked(m: const SiliconCrown68B&, feats: const f64[8]&,
                                     feat_mask: u32 = 0xFF, bench_tricking_penalty: f64 = 0.0) -> f64 {
    var acc: f64 = m.bias - 0.50 * max(0.0, bench_tricking_penalty);
    for i in 0..8 {
        if (feat_mask & ((1 as u32) << (i as u32))) != 0 {
            acc += m.w[i] * feats[i];
        }
    }
    return sigmoid_f64(acc);
}

pure fn silicon_crown_predict(m: const SiliconCrown68B&, feats: const f64[8]&,
                              bench_tricking_penalty: f64 = 0.0) -> f64 {
    return silicon_crown_predict_masked(m, feats, 0xFF, bench_tricking_penalty);
}

// Variant C (`53A-NN-ALIGN` + `54B-META-TUNER`): unfrozen information-theoretic consultant with learnable `bias`!
pure fn meta_it_predict(m: const MetaIt8B&, mi_pre_bits: f64, generic_density: f64,
                        dx_95_5_bonus: f64 = 0.0, revival_signal: f64 = 0.0) -> f64 {
    return sigmoid_f64(m.w_mi * mi_pre_bits + m.w_gden * generic_density +
                       0.15 * clamp(dx_95_5_bonus, 0.0, 1.0) +
                       0.10 * clamp(revival_signal, 0.0, 1.0) + m.bias);
}

pure fn is_regime_tok_ch(c: u8) -> bool {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') ||
           (c >= 'a' && c <= 'z') || c == '_' || c == ':' || c == '-';
}

// Scans DROPPED/KILLED entities whose `summary` encodes a different `regime=<hw_caps>:<n_scale>:<primitives_hash>`,
// returning indices of revival candidates when silicon/N/primitives change (`53A-NN-ALIGN`)!
fn sdlc_regime_revival_candidates(st: const SdlcState&, cur_regime: RegimeSig, out_idxs: i64[>..]&) {
    out_idxs.clear();
    var cur_tag: u8[>..] = [];
    format(cur_tag, "regime=", cur_regime.hw_caps, ":", cur_regime.n_scale, ":", cur_regime.primitives_hash);
    for i in 0..st.entities.len {
        let e = st.entities[i];
        let est = sdlc_str(st, e.status);
        if est != "DROPPED" && est != "KILLED" { continue; }
        let esum = sdlc_str(st, e.summary);
        var scan: i64 = 0;
        var has_regime = false;
        var matched_cur = false;
        while scan < esum.len {
            let rel = find(esum[scan..], "regime=");
            if rel < 0 { break; }
            let rpos = scan + rel;
            let left_ok = rpos == 0 || !is_regime_tok_ch(esum[rpos - 1]);
            if left_ok {
                has_regime = true;
                let end_p = rpos + cur_tag.len;
                let right_ok = end_p == esum.len || (end_p < esum.len && !is_regime_tok_ch(esum[end_p]));
                if right_ok && end_p <= esum.len && esum[rpos..end_p] == cur_tag[..] {
                    matched_cur = true;
                    break;
                }
            }
            scan = rpos + 7;
        }
        if has_regime && !matched_cur { out_idxs.push(i); }
    }
}

// Smoothness-matched NLMS + CROWN non-forgetting human `teach:` anchor update (`EXP-FWA5` + `54B-META-TUNER`):
// normalizes step size `eta = lr / (||x||^2 + 1.0)` with idle-silence guard (`||x||^2 < 1e-12`), updates BOTH
// `w` (with AWD L2 pull toward `anchor_w`) AND `bias` (unfrozen!), clamps weight drift within Frobenius ball `tau_f`,
// and advances `anchor_w` gently on Tier-3 human `teach:` events so human guidance compounds without forgetting!
fn silicon_crown_apply_teach(m: SiliconCrown68B&, feats: const f64[8]&, target: f64,
                             lr: f64 = 0.12, is_teach: bool = true, l2: f64 = 0.002,
                             w_bound: f64 = 6.0, feat_mask: u32 = 0xFF) {
    if !is_finite(target) || !is_finite(lr) { return; }
    var raw_norm2: f64 = 0.0;
    var norm2: f64 = 0.0;
    for i in 0..8 {
        if !is_finite(feats[i]) { return; }
        let s2 = feats[i] * feats[i];
        raw_norm2 += s2;
        if (feat_mask & ((1 as u32) << (i as u32))) != 0 { norm2 += s2; }
    }
    // Idle-silence guard triggers ONLY when the unmasked input vector itself is zero!
    if !is_finite(raw_norm2) || raw_norm2 < 1e-12 { return; }
    let wb = if is_finite(w_bound) { clamp(w_bound, 0.5, 16.0) } else { 6.0 };
    let reg = if is_finite(l2) { clamp(l2, 0.0, 0.25) } else { 0.002 };
    let eta = clamp(lr, 0.0, 2.0) / (norm2 + 1.0);
    let pred = silicon_crown_predict_masked(m, feats, feat_mask);
    let err = pred - clamp(target, 0.0, 1.0);
    var d_sq: f64 = 0.0;
    for i in 0..8 {
        let active = (feat_mask & ((1 as u32) << (i as u32))) != 0;
        let grad = if active { err * feats[i] } else { 0.0 };
        let awd = reg * (m.w[i] - m.anchor_w[i]);
        let nw = clamp(m.w[i] - eta * (grad + awd), -wb, wb);
        let d = nw - m.anchor_w[i];
        d_sq += d * d;
        m.w[i] = nw as! f32;
    }
    let nb = clamp(m.bias - eta * err, -wb, wb);
    m.bias = if is_finite(nb) { nb as! f32 } else { 0.0 };
    let fnrm = sqrt(d_sq);
    let tf: f64 = m.tau_f;
    if !is_finite(fnrm) {
        for i in 0..8 { m.w[i] = m.anchor_w[i]; }
    } else if tf > 0.0 && fnrm > tf {
        let sc = tf / fnrm;
        for i in 0..8 {
            m.w[i] = (m.anchor_w[i] + (m.w[i] - m.anchor_w[i]) * sc) as! f32;
        }
    }
    if is_teach {
        m.teach_count += 1;
        // Gently shift CROWN anchor toward human-taught weights (`||w - anchor_w||` strictly shrinks!).
        for i in 0..8 {
            m.anchor_w[i] = m.anchor_w[i] + 0.15 * (m.w[i] - m.anchor_w[i]);
        }
        m.anchor_bias = m.anchor_bias + 0.15 * (m.bias - m.anchor_bias);
    }
}

fn kolmo_apply_update(m: KolmoUnslop16B&, bits_per_loc: f64, cond_new_bits: f64,
                      prior_churn: f64, target: f64, lr: f64 = 0.12, l2: f64 = 0.002,
                      w_bound: f64 = 6.0) {
    if !is_finite(bits_per_loc) || !is_finite(cond_new_bits) || !is_finite(prior_churn) ||
       !is_finite(target) || !is_finite(lr) { return; }
    let norm2 = bits_per_loc * bits_per_loc + cond_new_bits * cond_new_bits + prior_churn * prior_churn + 1.0;
    if !is_finite(norm2) || norm2 < 1e-12 { return; }
    let wb = if is_finite(w_bound) { clamp(w_bound, 0.5, 16.0) } else { 6.0 };
    let reg = if is_finite(l2) { clamp(l2, 0.0, 0.25) } else { 0.002 };
    let eta = clamp(lr, 0.0, 1.5) / (norm2 + 1e-6);
    let err = kolmo_predict(m, bits_per_loc, cond_new_bits, prior_churn) - clamp(target, 0.0, 1.0);
    m.w_bpl   = clamp(m.w_bpl   - eta * (err * bits_per_loc  + reg * m.w_bpl),   -wb, wb) as! f32;
    m.w_cnb   = clamp(m.w_cnb   - eta * (err * cond_new_bits + reg * m.w_cnb),   -wb, wb) as! f32;
    m.w_churn = clamp(m.w_churn - eta * (err * prior_churn   + reg * m.w_churn), -wb, wb) as! f32;
    m.bias    = clamp(m.bias    - eta * err,                                      -wb, wb) as! f32;
}

// Unfrozen `MetaIt8B`: removes premature `0.05` floor clamp and learns `bias` so base-rate shift never freezes `m_mi`/`m_gden`!
fn meta_it_apply_update(m: MetaIt8B&, mi_pre_bits: f64, generic_density: f64,
                        target: f64, lr: f64 = 0.12, l2: f64 = 0.002, w_bound: f64 = 6.0) {
    if !is_finite(mi_pre_bits) || !is_finite(generic_density) || !is_finite(target) || !is_finite(lr) { return; }
    let norm2 = mi_pre_bits * mi_pre_bits + generic_density * generic_density + 1.0;
    if !is_finite(norm2) || norm2 < 1e-12 { return; }
    let wb = if is_finite(w_bound) { clamp(w_bound, 0.5, 16.0) } else { 6.0 };
    let reg = if is_finite(l2) { clamp(l2, 0.0, 0.25) } else { 0.002 };
    let eta = clamp(lr, 0.0, 1.5) / (norm2 + 1e-6);
    let err = meta_it_predict(m, mi_pre_bits, generic_density) - clamp(target, 0.0, 1.0);
    m.w_mi   = clamp(m.w_mi   - eta * (err * mi_pre_bits     + reg * m.w_mi),   -wb, wb) as! f32;
    m.w_gden = clamp(m.w_gden - eta * (err * generic_density + reg * m.w_gden), -wb, wb) as! f32;
    m.bias   = clamp(m.bias   - eta * err,                                       -wb, wb) as! f32;
}

// Persistent local shadow consultant state (`.gfork/local/consultants_state.json`, `0%` soundness trust!).
struct ConsultantWeights {
    kolmo:   KolmoUnslop16B  = KolmoUnslop16B {},
    crown:   SiliconCrown68B = SiliconCrown68B {},
    metait:  MetaIt8B        = MetaIt8B {},
    updates: i64             = 0,
    layer_m: LayerMState     = LayerMState {},
}

// Shared 3-consultant ensemble predict/update helpers (eliminates 7x copy-paste across live & replay paths!).
pure fn ensemble_predict3(cw: const ConsultantWeights&, bpl: f64, cnb: f64, churn: f64,
                          feats: const f64[8]&, mi: f64, gden: f64,
                          fmask: u32) -> f64, f64, f64 {
    let pk = kolmo_predict(cw.kolmo, bpl, cnb, churn);
    let pc = silicon_crown_predict_masked(cw.crown, feats, fmask);
    let pm = meta_it_predict(cw.metait, mi, gden);
    return pk, pc, pm;
}

fn ensemble_update3(cw: ConsultantWeights&, bpl: f64, cnb: f64, churn: f64,
                    feats: const f64[8]&, mi: f64, gden: f64, y: f64,
                    hp: const MetaHyperParams&, is_teach: bool, ips_w: f64 = 1.0) {
    cw.crown.tau_f = hp.tau_f as! f32;
    let iw = if is_finite(ips_w) { clamp(ips_w, 1.0, IPS_MAX_WEIGHT) } else { 1.0 };
    let eff_lr = clamp(hp.lr * iw, 0.0, 2.0);
    let eff_l2 = hp.l2 / iw;
    kolmo_apply_update(cw.kolmo, bpl, cnb, churn, y, eff_lr, eff_l2, hp.w_bound);
    silicon_crown_apply_teach(cw.crown, feats, y, eff_lr, is_teach, eff_l2, hp.w_bound, hp.feat_mask);
    meta_it_apply_update(cw.metait, mi, gden, y, eff_lr, eff_l2, hp.w_bound);
    cw.updates += 1;
}

// Frozen anchor predictor (`54A-0-META-SIGNAL` AnchoredMixView) using `anchor_w` + `anchor_bias`.
pure fn silicon_crown_predict_anchor(m: const SiliconCrown68B&, feats: const f64[8]&,
                                     feat_mask: u32 = 0xFF) -> f64 {
    var acc: f64 = m.anchor_bias;
    for i in 0..8 {
        if (feat_mask & ((1 as u32) << (i as u32))) != 0 {
            acc += m.anchor_w[i] * feats[i];
        }
    }
    return sigmoid_f64(acc);
}

// `54A-0-META-SIGNAL`: 2-float Fixed-Share Hedge (`alpha=0.05, eta=0.25`) over `(p_adapted, p_frozen)`.
pure fn silicon_crown_predict_raw(w: const f32[8]&, bias: f32, feats: const f64[8]&,
                                  feat_mask: u32 = 0xFF) -> f64 {
    var acc: f64 = bias;
    for i in 0..8 {
        if (feat_mask & ((1 as u32) << (i as u32))) != 0 { acc += w[i] * feats[i]; }
    }
    return sigmoid_f64(acc);
}

pure fn mixview_predict(cw: const ConsultantWeights&, p_adapt: f64, p_frozen: f64) -> f64 {
    let pa = if is_finite(p_adapt) { p_adapt } else { 0.5 };
    let pf = if is_finite(p_frozen) { p_frozen } else { 0.5 };
    let wa: f64 = cw.layer_m.mix_w_adapt;
    let wf: f64 = cw.layer_m.mix_w_frozen;
    let s = wa + wf;
    if !(s > 1e-9) { return clamp(0.5 * (pa + pf), 1e-4, 1.0 - 1e-4); }
    return clamp((wa * pa + wf * pf) / s, 1e-4, 1.0 - 1e-4);
}

fn mixview_hedge_update(lm: LayerMState&, p_adapt: f64, p_frozen: f64, y: f64) {
    if !is_finite(p_adapt) || !is_finite(p_frozen) || !is_finite(y) { return; }
    let la = bce_bits(p_adapt, y);
    let lf = bce_bits(p_frozen, y);
    let mn = min(la, lf);
    let wa = clamp(lm.mix_w_adapt as f64, 0.001, 0.999);
    let wf = clamp(lm.mix_w_frozen as f64, 0.001, 0.999);
    let ua = wa * exp(-0.25 * (la - mn));
    let uf = wf * exp(-0.25 * (lf - mn));
    let tot = ua + uf;
    if !(tot > 1e-12) {
        lm.mix_w_adapt = 0.50;
        lm.mix_w_frozen = 0.50;
        return;
    }
    let va = ua / tot;
    let vf = uf / tot;
    // Fixed-Share (`alpha = 0.05` uniform mixing across 2 experts: `0.95 * v + 0.025`).
    lm.mix_w_adapt = (0.95 * va + 0.025) as! f32;
    lm.mix_w_frozen = (0.95 * vf + 0.025) as! f32;
}

// Fail-closed anchor validity gate (`EXP-MT3` Law #2): disagreement stays OFF until schema & anchor are proved!
pure fn mixview_anchor_valid(cw: const ConsultantWeights&) -> bool {
    return cw.layer_m.frozen_schema_ver == META_FEAT_SCHEMA_VER &&
           ((cw.layer_m.ood_n >= 20 && cw.layer_m.frozen_auroc >= 0.52) || cw.crown.teach_count >= 5);
}

pure fn mixview_disagreement(cw: const ConsultantWeights&, p_adapt: f64, p_frozen: f64) -> f64 {
    if !mixview_anchor_valid(cw) || !is_finite(p_adapt) || !is_finite(p_frozen) { return 0.0; }
    return abs(p_adapt - p_frozen);
}

// Censored-safe Laplace EWMA for Smith Tier-0 failure rates (`[0.02, 0.80]`, updated ONLY for `executed_mask` bits!).
fn sdlc_meta_update_t0_p(cw: ConsultantWeights&, executed_mask: u32, failed_mask: u32) {
    for s in 0..6 {
        let bit = (1 as u32) << (s as u32);
        if (executed_mask & bit) == 0 { continue; }
        let y: f64 = if (failed_mask & bit) != 0 { 1.0 } else { 0.0 };
        let raw_cur = cw.layer_m.t0_p[s] as f64;
        let cur = if is_finite(raw_cur) { clamp(raw_cur, 0.02, 0.80) } else { 0.15 };
        let target = (y + 0.02) / 1.04;
        cw.layer_m.t0_p[s] = clamp(0.85 * cur + 0.15 * target, 0.02, 0.80) as! f32;
    }
}

fn read_f32_arr(jr: json::Reader&, dst: f32[:], check_bounds: bool, lo: f32, hi: f32) -> bool {
    if json::peek(jr) != '[' {
        json::skip(jr);
        return false;
    }
    var ok_v = true;
    var idx: i64 = 0;
    json::each_element(jr) {
        let v = json::read_number(jr);
        let fv = v as! f32;
        if !is_finite(v) || !is_finite(fv) || (check_bounds && !(fv >= lo && fv <= hi)) { ok_v = false; }
        else if idx < dst.len { dst[idx] = fv; }
        idx += 1;
    };
    return ok_v && idx == dst.len;
}

fn sdlc_meta_load_weights(root_dir: const u8[:], cw: ConsultantWeights&) -> bool {
    cw = ConsultantWeights {};
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var p: u8[>..] = [];
    fs::join(p, sroot[..], ".gfork/local/consultants_state.json");
    var raw: u8[>..] = [];
    if !read_file(p[..], raw) || raw.len < 4 { return false; }
    var tmp = ConsultantWeights {};
    var ok_v = true;
    var has_hp_tau = false;
    var jr = json::reader(raw[..]);
    json::each_member(jr) { k =>
        if k == "updates" {
            let u = json::read_int(jr);
            if u < 0 { ok_v = false; } else { tmp.updates = u; }
        } else if k == "k_bpl" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.kolmo.w_bpl = fv; }
        } else if k == "k_cnb" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.kolmo.w_cnb = fv; }
        } else if k == "k_churn" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.kolmo.w_churn = fv; }
        } else if k == "k_bias" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.kolmo.bias = fv; }
        } else if k == "c_bias" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.crown.bias = fv; }
        } else if k == "c_anchor_bias" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.crown.anchor_bias = fv; }
        } else if k == "c_teach" {
            let tc = json::read_int(jr);
            if tc < 0 || tc > 0x7FFFFFFF { ok_v = false; } else { tmp.crown.teach_count = tc as! i32; }
        } else if k == "c_tau_f" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) || !(fv > 0.0) { ok_v = false; }
            else {
                tmp.crown.tau_f = fv;
                if !has_hp_tau { tmp.layer_m.hp.tau_f = v; }
            }
        } else if k == "c_w" {
            if !read_f32_arr(jr, tmp.crown.w[..], false, 0.0, 0.0) { ok_v = false; }
        } else if k == "c_anchor_w" {
            if !read_f32_arr(jr, tmp.crown.anchor_w[..], false, 0.0, 0.0) { ok_v = false; }
        } else if k == "m_mi" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.metait.w_mi = fv; }
        } else if k == "m_gden" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.metait.w_gden = fv; }
        } else if k == "m_bias" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) { ok_v = false; } else { tmp.metait.bias = fv; }
        } else if k == "hp_lr" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v > 0.0 && v <= 2.0) { ok_v = false; } else { tmp.layer_m.hp.lr = v; }
        } else if k == "hp_l2" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 0.25) { ok_v = false; } else { tmp.layer_m.hp.l2 = v; }
        } else if k == "hp_wbound" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.5 && v <= 16.0) { ok_v = false; } else { tmp.layer_m.hp.w_bound = v; }
        } else if k == "hp_tau_f" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v > 0.0 && v <= 16.0) { ok_v = false; }
            else { tmp.layer_m.hp.tau_f = v; has_hp_tau = true; }
        } else if k == "hp_ville_alpha" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 1e-4 && v <= 0.25) { ok_v = false; } else { tmp.layer_m.hp.ville_alpha = v; }
        } else if k == "hp_ville_stalls" {
            let vs = json::read_int(jr);
            if vs < 2 || vs > 128 { ok_v = false; } else { tmp.layer_m.hp.ville_min_stalls = vs; }
        } else if k == "hp_fmask" {
            let fm = json::read_int(jr);
            if fm <= 0 || fm > 255 { ok_v = false; } else { tmp.layer_m.hp.feat_mask = fm as! u32; }
        } else if k == "hp_rev" {
            let hr = json::read_int(jr);
            if hr < 1 || hr > 0x7FFFFFFF { ok_v = false; } else { tmp.layer_m.hp.hp_rev = hr as! i32; }
        } else if k == "active_tactic" {
            let at = json::read_int(jr);
            if at < 1 || at > 5 { ok_v = false; } else { tmp.layer_m.active_tactic = at as! i32; }
        } else if k == "tactic_switches" {
            let ts = json::read_int(jr);
            if ts < 0 { ok_v = false; } else { tmp.layer_m.tactic_switches = ts; }
        } else if k == "tactic_pruned_mask" {
            let pm = json::read_int(jr);
            if pm < 0 || pm > 31 { ok_v = false; } else { tmp.layer_m.tactic_pruned_mask = pm as! u32; }
        } else if k == "ood_n" {
            let n = json::read_int(jr);
            if n < 0 { ok_v = false; } else { tmp.layer_m.ood_n = n; }
        } else if k == "ood_pos" {
            let n = json::read_int(jr);
            if n < 0 { ok_v = false; } else { tmp.layer_m.ood_pos = n; }
        } else if k == "ood_auroc" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.ood_auroc = v; }
        } else if k == "ood_brier" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.ood_brier = v; }
        } else if k == "ood_ece" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.ood_ece = v; }
        } else if k == "ood_max_group_ece" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.ood_max_group_ece = v; }
        } else if k == "ood_mag_savi" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0) { ok_v = false; } else { tmp.layer_m.ood_mag_savi = v; }
        } else if k == "ood_mdl_gain" {
            let v = json::read_number(jr);
            if !is_finite(v) { ok_v = false; } else { tmp.layer_m.ood_mdl_gain = v; }
        } else if k == "ood_cal_ok" {
            tmp.layer_m.ood_cal_ok = json::read_bool(jr);
        } else if k == "mix_w_adapt" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.mix_w_adapt = fv; }
        } else if k == "mix_w_frozen" {
            let v = json::read_number(jr); let fv = v as! f32;
            if !is_finite(v) || !is_finite(fv) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.mix_w_frozen = fv; }
        } else if k == "frozen_schema_ver" {
            let sv = json::read_int(jr);
            if sv < 0 || sv > 0x7FFFFFFF { ok_v = false; } else { tmp.layer_m.frozen_schema_ver = sv as! i32; }
        } else if k == "frozen_auroc" {
            let v = json::read_number(jr);
            if !is_finite(v) || !(v >= 0.0 && v <= 1.0) { ok_v = false; } else { tmp.layer_m.frozen_auroc = v; }
        } else if k == "merges_since_tune" {
            let mt = json::read_int(jr);
            if mt < 0 { ok_v = false; } else { tmp.layer_m.merges_since_tune = mt; }
        } else if k == "t0_p" {
            if !read_f32_arr(jr, tmp.layer_m.t0_p[..], true, 0.02 as! f32, 0.80 as! f32) { ok_v = false; }
        } else { json::skip(jr); }
    };
    let mix_sum: f64 = (tmp.layer_m.mix_w_adapt as f64) + tmp.layer_m.mix_w_frozen;
    if !json::finish(jr) || !ok_v || tmp.layer_m.ood_pos > tmp.layer_m.ood_n ||
       !(abs(mix_sum - 1.0) <= 0.01) {
        return false;
    }
    if !sdlc_meta_cal_ok(tmp.layer_m.ood_n, tmp.layer_m.ood_ece,
                         tmp.layer_m.ood_max_group_ece, tmp.layer_m.ood_auroc) {
        tmp.layer_m.ood_cal_ok = false;
    }
    cw = tmp;
    return true;
}

fn sdlc_meta_save_weights_unlocked(sroot: const u8[:], cw: const ConsultantWeights&) -> bool {
    var ldir: u8[>..] = [];
    fs::join(ldir, sroot, ".gfork/local");
    let _ = fs::make_dirs(ldir[..]);
    var p: u8[>..] = [];
    fs::join(p, ldir[..], "consultants_state.json");
    var buf: u8[>..] = [];
    format(buf, "{\"schema\":\"gfork.consultants.v1\",\"updates\":", cw.updates, ",\"k_bpl\":");
    json::format_number(buf, cw.kolmo.w_bpl);
    buf.append(",\"k_cnb\":"); json::format_number(buf, cw.kolmo.w_cnb);
    buf.append(",\"k_churn\":"); json::format_number(buf, cw.kolmo.w_churn);
    buf.append(",\"k_bias\":"); json::format_number(buf, cw.kolmo.bias);
    buf.append(",\"c_bias\":"); json::format_number(buf, cw.crown.bias);
    buf.append(",\"c_anchor_bias\":"); json::format_number(buf, cw.crown.anchor_bias);
    format(buf, ",\"c_teach\":", cw.crown.teach_count, ",\"c_tau_f\":");
    json::format_number(buf, cw.crown.tau_f);
    buf.append(",\"c_w\":[");
    for i in 0..8 {
        if i > 0 { buf.push(','); }
        json::format_number(buf, cw.crown.w[i]);
    }
    buf.append("],\"c_anchor_w\":[");
    for i in 0..8 {
        if i > 0 { buf.push(','); }
        json::format_number(buf, cw.crown.anchor_w[i]);
    }
    buf.append("],\"m_mi\":"); json::format_number(buf, cw.metait.w_mi);
    buf.append(",\"m_gden\":"); json::format_number(buf, cw.metait.w_gden);
    buf.append(",\"m_bias\":"); json::format_number(buf, cw.metait.bias);
    buf.append(",\"hp_lr\":"); json::format_number(buf, cw.layer_m.hp.lr);
    buf.append(",\"hp_l2\":"); json::format_number(buf, cw.layer_m.hp.l2);
    buf.append(",\"hp_wbound\":"); json::format_number(buf, cw.layer_m.hp.w_bound);
    buf.append(",\"hp_tau_f\":"); json::format_number(buf, cw.layer_m.hp.tau_f);
    buf.append(",\"hp_ville_alpha\":"); json::format_number(buf, cw.layer_m.hp.ville_alpha);
    format(buf, ",\"hp_ville_stalls\":", cw.layer_m.hp.ville_min_stalls,
           ",\"hp_fmask\":", cw.layer_m.hp.feat_mask,
           ",\"hp_rev\":", cw.layer_m.hp.hp_rev,
           ",\"active_tactic\":", cw.layer_m.active_tactic,
           ",\"tactic_switches\":", cw.layer_m.tactic_switches,
           ",\"tactic_pruned_mask\":", cw.layer_m.tactic_pruned_mask,
           ",\"ood_n\":", cw.layer_m.ood_n,
           ",\"ood_pos\":", cw.layer_m.ood_pos, ",\"ood_auroc\":");
    json::format_number(buf, cw.layer_m.ood_auroc);
    buf.append(",\"ood_brier\":"); json::format_number(buf, cw.layer_m.ood_brier);
    buf.append(",\"ood_ece\":"); json::format_number(buf, cw.layer_m.ood_ece);
    buf.append(",\"ood_max_group_ece\":"); json::format_number(buf, cw.layer_m.ood_max_group_ece);
    buf.append(",\"ood_mag_savi\":"); json::format_number(buf, cw.layer_m.ood_mag_savi);
    buf.append(",\"ood_mdl_gain\":"); json::format_number(buf, cw.layer_m.ood_mdl_gain);
    format(buf, ",\"ood_cal_ok\":", if cw.layer_m.ood_cal_ok { "true" } else { "false" }, ",\"mix_w_adapt\":");
    json::format_number(buf, cw.layer_m.mix_w_adapt);
    buf.append(",\"mix_w_frozen\":"); json::format_number(buf, cw.layer_m.mix_w_frozen);
    format(buf, ",\"frozen_schema_ver\":", cw.layer_m.frozen_schema_ver, ",\"frozen_auroc\":");
    json::format_number(buf, cw.layer_m.frozen_auroc);
    format(buf, ",\"merges_since_tune\":", cw.layer_m.merges_since_tune, ",\"t0_p\":[");
    for i in 0..6 {
        if i > 0 { buf.push(','); }
        json::format_number(buf, cw.layer_m.t0_p[i]);
    }
    buf.append("]}\n");
    return write_file_atomic(p[..], buf[..]);
}

fn sdlc_meta_save_weights(root_dir: const u8[:], cw: const ConsultantWeights&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    return sdlc_meta_save_weights_unlocked(sroot[..], cw);
}

// Non-blocking merge counter bump (`>=25` merges triggers `tune_stale` advisory nudge).
fn sdlc_meta_note_merge(root_dir: const u8[:]) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    var cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(sroot[..], cw);
    cw.layer_m.merges_since_tune += 1;
    return sdlc_meta_save_weights_unlocked(sroot[..], cw);
}

// Shared subsystem domain classifier (zero train-serve skew between git loader and live feature extractor!).
// Returns 5-bit mask: bit0=cpp, bit1=std, bit2=sec, bit3=tla, bit4=gpu.
pure fn sdlc_meta_domain_mask(s: const u8[:]) -> u32 {
    var m: u32 = 0;
    if find_bytes(s, "src/") >= 0 || find_bytes(s, "src\\") >= 0 ||
       find_bytes(s, ".cpp") >= 0 || find_bytes(s, ".h,") >= 0 || ends_with(s, ".h") { m |= 1; }
    if find_bytes(s, "stdlib/") >= 0 { m |= 2; }
    if has_ci_sub(s, "sec") || has_ci_sub(s, "http") || has_ci_sub(s, "tls") ||
       has_ci_sub(s, "cas") || has_ci_sub(s, "auth") || has_ci_sub(s, "checks") { m |= 4; }
    if ends_with(s, ".tla") || find_bytes(s, ".tla") >= 0 || find_bytes(s, "gfork_tla") >= 0 ||
       find_bytes(s, "/tla/") >= 0 || find_bytes(s, "tla_") >= 0 { m |= 8; }
    if has_ci_sub(s, "gpu") || has_ci_sub(s, "simd") { m |= 16; }
    return m;
}

// Deterministic causal feature extractor (`54A-0-META-SIGNAL`):
// Uses real `zstd_bpl`, `del_ratio`, and 3-step delayed `fix_ema` when available while preserving all 4
// subsystem flags (`cpp/sec/tla/gpu`) and dropping noisy `ticket_id.len`/`prior_touches`/`dir_spread`/`branch_den`.
fn sdlc_meta_extract_feats(ticket_id: const u8[:], cone: const u8[:], rework: i64,
                           friction_cnt: i64, out_bpl: f64&, out_cnb: f64&, out_churn: f64&,
                           out_feats: f64[8]&, out_mi: f64&, out_gden: f64&,
                           zstd_bpl: f64 = -1.0, fix_ema: f64 = -1.0, del_ratio: f64 = 0.0) {
    let _ = ticket_id.len;
    var n_files: i64 = if cone.len > 0 { 1 } else { 0 };
    for b in cone { if b == ',' { n_files += 1; } }
    let dm = sdlc_meta_domain_mask(cone);
    let has_cpp = (dm & 1) != 0;
    let has_std = (dm & 2) != 0;
    let has_sec = (dm & 4) != 0;
    let has_tla = (dm & 8) != 0;
    let has_gpu = (dm & 16) != 0;
    let zb_ok = is_finite(zstd_bpl) && zstd_bpl >= 0.0;
    let fe_ok = is_finite(fix_ema) && fix_ema >= 0.0;
    let dr = if is_finite(del_ratio) { clamp(del_ratio, 0.0, 1.0) } else { 0.0 };
    out_bpl = if zb_ok {
        clamp(zstd_bpl, 0.05, 1.5)
    } else {
        clamp(0.15 + n_files * 0.08 + (if has_cpp { 0.35 } else { 0.0 }), 0.05, 1.5)
    };
    out_cnb = clamp(dr * 0.85 + (if has_std { 0.25 } else { 0.0 }) + (if n_files > 1 { 0.15 } else { 0.05 }), 0.05, 1.5);
    out_churn = clamp(rework * 0.30 + friction_cnt * 0.40 + (if fe_ok { fix_ema * 0.90 } else { 0.0 }), 0.0, 2.0);
    out_feats[0] = out_bpl;
    out_feats[1] = out_cnb;
    out_feats[2] = out_churn;
    out_feats[3] = if has_cpp { 1.0 } else { 0.0 };
    out_feats[4] = if has_sec { 1.0 } else { 0.0 };
    out_feats[5] = if has_tla { 1.0 } else { 0.0 };
    out_feats[6] = if has_gpu { 1.0 } else { 0.0 };
    out_feats[7] = clamp(if fe_ok { fix_ema } else { friction_cnt * 0.5 }, 0.0, 1.0);
    out_mi   = clamp(0.30 + dr * 0.35 + (if has_sec { 0.30 } else { 0.0 }) + (if has_cpp { 0.25 } else { 0.0 }), 0.1, 1.5);
    out_gden = clamp(0.20 + dr * 0.40 + (if has_tla || has_gpu { 0.25 } else { 0.0 }), 0.1, 1.5);
}

// Monotone-Only Risk Governor (`53C-REGIMES-EPOCH-IMMUNE`): computes `effective_tier = max(req_tier, risk_tier)`.
// `0%` ML soundness trust: can ONLY escalate verification tier (`0 -> 1 -> 2`), NEVER downgrade!
pure fn sdlc_meta_risk_tier(req_tier: i64, cw: const ConsultantWeights&, cone_friction_cnt: i64,
                            bits_per_loc: f64, cond_new_bits: f64, prior_churn: f64,
                            feats: const f64[8]&, mi_pre_bits: f64, generic_density: f64) -> i64
    ensures result >= req_tier
{
    let pk, pc, pm = ensemble_predict3(cw, bits_per_loc, cond_new_bits, prior_churn,
                                       feats, mi_pre_bits, generic_density, cw.layer_m.hp.feat_mask);
    let risk = (pk + pc + pm) / 3.0;
    var rtier: i64 = 0;
    if cone_friction_cnt >= 2 || risk >= 0.78 { rtier = 2; }
    else if cone_friction_cnt >= 1 || risk >= 0.62 { rtier = 1; }
    return if rtier > req_tier { rtier } else { req_tier };
}

// 4-Action Self-Simplifying Harness (`Kill` / `LooPrune` / `Ratchet` / `Graduate` / `Keep`)
enum HarnessAction {
    Keep,
    Kill,
    LooPrune,
    Ratchet,
    Graduate,
}

pure fn harness_action_name(a: HarnessAction) -> const u8[:] {
    return match a {
        .Keep     => "KEEP",
        .Kill     => "KILL",
        .LooPrune => "LOO_PRUNE",
        .Ratchet  => "RATCHET",
        .Graduate => "GRADUATE",
    };
}

// Evaluates a shadow consultant strictly on blind-OOD Prequential MDL gain + SAVI wealth + LOO delta.
pure fn sdlc_eval_harness_action(episodes: i64, mdl_gain_bits: f64, savi_wealth: f64,
                                 min_loo_delta_bits: f64, baseline_beat_streak: i64) -> HarnessAction {
    if !(mdl_gain_bits == mdl_gain_bits) || !(savi_wealth == savi_wealth) { return HarnessAction.Kill; }
    if episodes >= 20 && mdl_gain_bits <= 0.0 { return HarnessAction.Kill; }
    if episodes >= 10 && min_loo_delta_bits <= 0.0 { return HarnessAction.LooPrune; }
    if episodes >= 100 && mdl_gain_bits > 8.0 && savi_wealth >= 100.0 && baseline_beat_streak >= 10 {
        return HarnessAction.Graduate;
    }
    if episodes >= 15 && mdl_gain_bits > 2.0 && savi_wealth >= 20.0 { return HarnessAction.Ratchet; }
    return HarnessAction.Keep;
}

// Layer-1 3-Bar Anti-Overfit RSI Promotion (`>= 3` independent tickets, `>= 1` verifier win, `0` Layer-0 edits).
fn sdlc_promote_lesson_3bar(st: MemStore&, tenant_id: u32, blame_mask: u32,
                            independent_tickets: i64, verifier_wins: i64, touches_layer0: bool,
                            title: const u8[:], summary: const u8[:], now_ms: u64) -> u32, bool {
    if blame_mask == 0 || independent_tickets < 3 || verifier_wins < 1 || touches_layer0 {
        return 0, false;
    }
    var tagged: u8[>..] = [];
    format(tagged, "perf_lesson1:-:blame=", blame_mask, ":", title);
    return mem_put_node(st, tenant_id, TrustTier.VerifierProved, MEM_FLAG_ESSENTIAL,
                        tagged[..], summary, summary, blame_mask, 0, now_ms, false);
}

// Two-phase `PRE`/`POST` anti-hindsight episode sealing into `.gfork/episodes.roots.jsonl` via `CompactMmr`!
struct ShadowSeal {
    phase:          u8     = 0, // 0=PRE, 1=POST
    ticket_id:      u8[64] = [0; 64],
    ticket_len:     i32    = 0,
    pre_hash_hex:   u8[64] = [0; 64],
    pred_kolmo:     f64    = 0.5,
    pred_crown:     f64    = 0.5,
    pred_metait:    f64    = 0.5,
    actual_outcome: i32    = -1, // -1 in PRE, 0 or 1 in POST
    blame_mask:     u32    = 0,
    mmr_root_hex:   u8[64] = [0; 64],
}

pure fn hex_nibble(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'f' { return 10 + (c - 'a'); }
    if c >= 'A' && c <= 'F' { return 10 + (c - 'A'); }
    return -1;
}

fn decode_hex32(hex: const u8[:], out: u8[32]&) -> bool {
    if hex.len != 64 { return false; }
    for i in 0..32 {
        let hi = hex_nibble(hex[i * 2]);
        let lo = hex_nibble(hex[i * 2 + 1]);
        if hi < 0 || lo < 0 { return false; }
        out[i] = ((hi << 4) | lo) as! u8;
    }
    return true;
}

pure fn quant_milli(v: f64) -> i64 {
    if !(v == v) { return 500; }
    return (clamp(v, 0.0, 1.0) * 1000.0 + 0.5) as! i64;
}

fn compute_seal_digest(phase_tag: const u8[:], ticket_id: const u8[:],
                       pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64,
                       blame_mask: u32, pre_hash_hex: const u8[:]) -> u8[32] {
    var pre: u8[>..] = [];
    format(pre, "gfork.episode_seal.v1|", phase_tag, "|", ticket_id, "|",
           quant_milli(pred_k), "|", quant_milli(pred_c), "|", quant_milli(pred_m), "|",
           outcome, "|", blame_mask, "|", pre_hash_hex);
    return blake3::hash(pre[..]);
}

fn format_episode_seal_line(out: u8[>..]&, phase_tag: const u8[:], ticket_id: const u8[:],
                            pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64, blame_mask: u32,
                            pre_hash_hex: const u8[:], seal_hex: const u8[:], mmr_hex: const u8[:]) {
    out.append("{\"schema\":\"gfork.episode_seal.v1\",\"phase\":");
    json::format_string(out, phase_tag);
    out.append(",\"ticket\":");
    json::format_string(out, ticket_id);
    out.append(",\"pred_kolmo\":"); json::format_number(out, pred_k);
    out.append(",\"pred_crown\":"); json::format_number(out, pred_c);
    out.append(",\"pred_metait\":"); json::format_number(out, pred_m);
    format(out, ",\"outcome\":", outcome, ",\"blame_mask\":", blame_mask, ",\"pre_hash\":");
    json::format_string(out, pre_hash_hex);
    format(out, ",\"seal_hash\":\"", seal_hex, "\",\"mmr_root\":\"", mmr_hex, "\"}\n");
}

fn append_episode_root_seal_unlocked(sroot: const u8[:], phase_tag: const u8[:], ticket_id: const u8[:],
                                     pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64, blame_mask: u32,
                                     pre_hash_hex: const u8[:], out_seal_hex: u8[>..]&) -> bool {
    var gdir: u8[>..] = [];
    fs::join(gdir, sroot, ".gfork");
    let _ = fs::make_dirs(gdir[..]);
    var rpath: u8[>..] = [];
    fs::join(rpath, gdir[..], "episodes.roots.jsonl");

    var existing: u8[>..] = [];
    let _ = read_file(rpath[..], existing);
    var mmr = blake3::CompactMmr {};
    blake3::mmr_init(mmr);
    each_split(existing[..], '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' {
            var jr = json::reader(t);
            var sh: u8[>..] = [];
            var sc: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "seal_hash" { sc.clear(); sh.clear(); sh.append(json::read_string(jr, sc)); }
                else { json::skip(jr); }
            };
            var leaf: u8[32] = [0; 32];
            if json::finish(jr) && decode_hex32(sh[..], leaf) {
                let _ = blake3::mmr_append(mmr, leaf);
            }
        }
    };

    let dig = compute_seal_digest(phase_tag, ticket_id, pred_k, pred_c, pred_m, outcome, blame_mask, pre_hash_hex);
    let _ = blake3::mmr_append(mmr, dig);
    let mroot = blake3::mmr_root(mmr);
    var mhex: u8[>..] = [];
    blake3::to_hex(mroot, mhex);
    out_seal_hex.clear();
    blake3::to_hex(dig, out_seal_hex);

    var line: u8[>..] = [];
    format_episode_seal_line(line, phase_tag, ticket_id, pred_k, pred_c, pred_m, outcome, blame_mask,
                             pre_hash_hex, out_seal_hex[..], mhex[..]);

    existing.append(line[..]);
    return write_file_atomic(rpath[..], existing[..]);
}

fn append_episode_root_seal(root_dir: const u8[:], phase_tag: const u8[:], ticket_id: const u8[:],
                            pred_k: f64, pred_c: f64, pred_m: f64, outcome: i64, blame_mask: u32,
                            pre_hash_hex: const u8[:], out_seal_hex: u8[>..]&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    return append_episode_root_seal_unlocked(sroot[..], phase_tag, ticket_id, pred_k, pred_c, pred_m,
                                             outcome, blame_mask, pre_hash_hex, out_seal_hex);
}

struct PreSealRec {
    hash:    u8[64] = [0; 64],
    pred_k:  f64    = 0.5,
    pred_c:  f64    = 0.5,
    pred_m:  f64    = 0.5,
    settled: bool   = false,
}

// Compact rollup of verified PRE->POST shadow NN leaderboard metrics (for `gmem sdlc stats` & `leaderboard`).
struct LeaderboardSummary {
    n_pre:    i64 = 0,
    n_post:   i64 = 0,
    brier_k:  f64 = 0.0,
    brier_c:  f64 = 0.0,
    brier_m:  f64 = 0.0,
    gain_k:   f64 = 0.0,
    gain_c:   f64 = 0.0,
    gain_m:   f64 = 0.0,
    loo_k:    f64 = 0.0,
    loo_c:    f64 = 0.0,
    loo_m:    f64 = 0.0,
    savi_k:   f64 = 1.0,
    savi_c:   f64 = 1.0,
    savi_m:   f64 = 1.0,
    streak_k: i64 = 0,
    streak_c: i64 = 0,
    streak_m: i64 = 0,
}

fn sdlc_leaderboard_compute(root_dir: const u8[:], what_if: const u8[:], out: LeaderboardSummary&) {
    out = LeaderboardSummary {};
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return; }
    var rpath: u8[>..] = [];
    fs::join(rpath, sroot[..], ".gfork/episodes.roots.jsonl");
    var raw: u8[>..] = [];
    let _ = read_file(rpath[..], raw);

    var pre_recs: PreSealRec[>..] = [];
    var pre_idx = dictionary<u64, i64> {};
    var brier_k: f64 = 0.0; var brier_c: f64 = 0.0; var brier_m: f64 = 0.0;
    var base_brier: f64 = 0.0;
    var max_ep_k: f64 = -1e18; var max_ep_c: f64 = -1e18; var max_ep_m: f64 = -1e18;
    var ms_k = gfork_opt::mag_savi_init(0.05);
    var ms_c = gfork_opt::mag_savi_init(0.05);
    var ms_m = gfork_opt::mag_savi_init(0.05);
    var pos_seen: i64 = 0;
    let _ = what_if; // `54A-META-PERFORMATIVE-MULTICAL-DTACI`: deleted dead `wi_scale=1.15` stub!

    each_split(raw[..], '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' {
            var jr = json::reader(t);
            var ph: u8[>..] = []; var tk: u8[>..] = []; var pre_h: u8[>..] = []; var seal_h: u8[>..] = [];
            var pk: f64 = 0.5; var pc: f64 = 0.5; var pm: f64 = 0.5;
            var oc: i64 = -1; var bm: i64 = 0;
            var sc: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "phase" { sc.clear(); ph.clear(); ph.append(json::read_string(jr, sc)); }
                else if k == "ticket" { sc.clear(); tk.clear(); tk.append(json::read_string(jr, sc)); }
                else if k == "pre_hash" { sc.clear(); pre_h.clear(); pre_h.append(json::read_string(jr, sc)); }
                else if k == "seal_hash" { sc.clear(); seal_h.clear(); seal_h.append(json::read_string(jr, sc)); }
                else if k == "pred_kolmo" { pk = json::read_number(jr); }
                else if k == "pred_crown" { pc = json::read_number(jr); }
                else if k == "pred_metait" { pm = json::read_number(jr); }
                else if k == "outcome" { oc = json::read_int(jr); }
                else if k == "blame_mask" { bm = json::read_int(jr); }
                else { json::skip(jr); }
            };
            if json::finish(jr) && seal_h.len == 64 {
                let expect_d = compute_seal_digest(ph[..], tk[..], pk, pc, pm, oc, bm as! u32, pre_h[..]);
                var expect_hex: u8[>..] = [];
                blake3::to_hex(expect_d, expect_hex);
                if expect_hex[..] == seal_h[..] {
                    if ph[..] == "PRE" {
                        if pk >= 0.0 && pk <= 1.0 && pc >= 0.0 && pc <= 1.0 && pm >= 0.0 && pm <= 1.0 {
                            let sh_k = fnv1a_64(seal_h[..]);
                            var dup_pre = false;
                            let hit_i = pre_idx.get(sh_k) ?? -1;
                            if hit_i >= 0 && pre_recs[hit_i].hash[..] == seal_h[..] {
                                dup_pre = true;
                            } else if hit_i >= 0 {
                                for pi in 0..pre_recs.len {
                                    if pre_recs[pi].hash[..] == seal_h[..] { dup_pre = true; break; }
                                }
                            }
                            if !dup_pre {
                                out.n_pre += 1;
                                let ni = pre_recs.len;
                                var pr = PreSealRec { pred_k: pk, pred_c: pc, pred_m: pm, .. };
                                for j in 0..64 { pr.hash[j] = seal_h[j]; }
                                pre_recs.push(pr);
                                let _ = insert(pre_idx, sh_k, ni);
                            }
                        }
                    } else if ph[..] == "POST" && (oc == 0 || oc == 1) && pre_h.len == 64 {
                        let ph_k = fnv1a_64(pre_h[..]);
                        var found_i: i64 = pre_idx.get(ph_k) ?? -1;
                        if found_i >= 0 && pre_recs[found_i].hash[..] != pre_h[..] {
                            found_i = -1;
                            for pi in 0..pre_recs.len {
                                if pre_recs[pi].hash[..] == pre_h[..] { found_i = pi; break; }
                            }
                        }
                        if found_i >= 0 && !pre_recs[found_i].settled {
                            pre_recs[found_i].settled = true;
                            let cpk = clamp(if is_finite(pre_recs[found_i].pred_k) { pre_recs[found_i].pred_k } else { 0.5 }, 0.0, 1.0);
                            let cpc = clamp(if is_finite(pre_recs[found_i].pred_c) { pre_recs[found_i].pred_c } else { 0.5 }, 0.0, 1.0);
                            let cpm = clamp(if is_finite(pre_recs[found_i].pred_m) { pre_recs[found_i].pred_m } else { 0.5 }, 0.0, 1.0);
                            let p_base = (pos_seen + 1.0) / (out.n_post + 2.0);
                            out.n_post += 1;
                            let y = oc as f64;
                            if oc == 1 { pos_seen += 1; }
                            let dk = cpk - y; let bk = dk * dk; brier_k += bk;
                            let dc = cpc - y; let bc = dc * dc; brier_c += bc;
                            let dm = cpm - y; let bm_v = dm * dm; brier_m += bm_v;
                            // `54A-META-PERFORMATIVE-MULTICAL-DTACI` (`EXP-GT3.3`): score strictly against causal
                            // base-rate `p_base` (never hardcoded `0.5`, which gave constant-0.26 dummies fake +10.56 gain!).
                            let db = p_base - y; let bb = db * db; base_brier += bb;
                            let ep_gk = (bb - bk) * 4.0;
                            let ep_gc = (bb - bc) * 4.0;
                            let ep_gm = (bb - bm_v) * 4.0;
                            if ep_gk > max_ep_k { max_ep_k = ep_gk; }
                            if ep_gc > max_ep_c { max_ep_c = ep_gc; }
                            if ep_gm > max_ep_m { max_ep_m = ep_gm; }
                            out.savi_k = gfork_opt::mag_savi_update(ms_k, bk, bb, 1.0);
                            out.savi_c = gfork_opt::mag_savi_update(ms_c, bc, bb, 1.0);
                            out.savi_m = gfork_opt::mag_savi_update(ms_m, bm_v, bb, 1.0);
                            if bk < bb { out.streak_k += 1; } else { out.streak_k = 0; }
                            if bc < bb { out.streak_c += 1; } else { out.streak_c = 0; }
                            if bm_v < bb { out.streak_m += 1; } else { out.streak_m = 0; }
                        }
                    }
                }
            }
        }
    };
    let inv_n = if out.n_post > 0 { 1.0 / (out.n_post as f64) } else { 1.0 };
    out.brier_k = if out.n_post > 0 { brier_k * inv_n } else { 0.0 };
    out.brier_c = if out.n_post > 0 { brier_c * inv_n } else { 0.0 };
    out.brier_m = if out.n_post > 0 { brier_m * inv_n } else { 0.0 };
    out.gain_k = (base_brier - brier_k) * 4.0;
    out.gain_c = (base_brier - brier_c) * 4.0;
    out.gain_m = (base_brier - brier_m) * 4.0;
    out.loo_k = if out.n_post > 1 { out.gain_k - max_ep_k } else { out.gain_k };
    out.loo_c = if out.n_post > 1 { out.gain_c - max_ep_c } else { out.gain_c };
    out.loo_m = if out.n_post > 1 { out.gain_m - max_ep_m } else { out.gain_m };
}

// `gmem sdlc leaderboard [--what-if-charter=<rev|csv>]`: evaluates all 3 shadow consultants strictly against
// cryptographically verified `PRE`->`POST` seal pairs (anti-hindsight!) + live SAVI wealth, LOO stability, & beat streaks!
fn sdlc_leaderboard_report(root_dir: const u8[:], what_if: const u8[:], as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var ls = LeaderboardSummary {};
    sdlc_leaderboard_compute(root_dir, what_if, ls);
    let ak = sdlc_eval_harness_action(ls.n_post, ls.gain_k, ls.savi_k, ls.loo_k, ls.streak_k);
    let ac = sdlc_eval_harness_action(ls.n_post, ls.gain_c, ls.savi_c, ls.loo_c, ls.streak_c);
    let am = sdlc_eval_harness_action(ls.n_post, ls.gain_m, ls.savi_m, ls.loo_m, ls.streak_m);
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"leaderboard\",\"mode\":\"shadow_0pct_blocking\"",
               ",\"pre_seals\":", ls.n_pre, ",\"post_seals\":", ls.n_post, ",\"what_if\":");
        json::format_string(out, what_if);
        out.append(",\"consultants\":[{\"name\":\"KOLMO-UNSLOP\",\"bytes\":16,\"brier\":");
        json::format_number(out, ls.brier_k);
        format(out, ",\"action\":\"", harness_action_name(ak), "\"},{\"name\":\"SILICON-CROWN\",\"bytes\":68,\"brier\":");
        json::format_number(out, ls.brier_c);
        format(out, ",\"action\":\"", harness_action_name(ac), "\"},{\"name\":\"META-IT\",\"bytes\":12,\"brier\":");
        json::format_number(out, ls.brier_m);
        format(out, ",\"action\":\"", harness_action_name(am), "\"}]}\n");
    } else {
        format(out, "gmem sdlc leaderboard (shadow 0%-blocking, pre=", ls.n_pre, " post=", ls.n_post,
               if what_if.len > 0 { " what_if=" } else { "" }, what_if, ")\n",
               "  1. KOLMO-UNSLOP  (16B) brier=", ls.brier_k, " action=", harness_action_name(ak), "\n",
               "  2. SILICON-CROWN (68B) brier=", ls.brier_c, " action=", harness_action_name(ac), "\n",
               "  3. META-IT       (12B) brier=", ls.brier_m, " action=", harness_action_name(am), "\n");
    }
    return 0;
}

fn sdlc_meta_card_disagree(cw: const ConsultantWeights&, eid: const u8[:], ec: const u8[:],
                           rework: i64, fric: i64) -> f64 {
    if !mixview_anchor_valid(cw) { return 0.0; }
    var bpl: f64 = 0.0; var cnb: f64 = 0.0; var churn: f64 = 0.0;
    var fv: f64[8] = [0.0; 8]; var mi: f64 = 0.0; var gd: f64 = 0.0;
    sdlc_meta_extract_feats(eid, ec, rework, fric, bpl, cnb, churn, fv, mi, gd);
    let pc = silicon_crown_predict_masked(cw.crown, fv, cw.layer_m.hp.feat_mask);
    let pf = silicon_crown_predict_anchor(cw.crown, fv, cw.layer_m.hp.feat_mask);
    return mixview_disagreement(cw, pc, pf);
}

// `gmem sdlc ask`: DtAci uncertainty-gated `<= 2`/phase Decision Cards + concise non-blocking Layer-M advisory!
fn sdlc_ask_cards(root_dir: const u8[:], max_cards: i64, as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var st = SdlcState {};
    if !sdlc_load_state(root_dir, st) { return 1; }
    var cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(root_dir, cw);
    let cap = clamp(max_cards, 1, 2);
    var card_idx: i64[>..] = [];
    let anchor_ok = mixview_anchor_valid(cw);
    // Prioritize: (1) MVReg conflicts, (2) open FRICTION, (3) PROPOSED REQs (ranked by gated `AnchoredMixView` disagree!).
    for i in 0..st.entities.len {
        if card_idx.len >= cap { break; }
        let e = st.entities[i];
        if e.n_heads > 1 || sdlc_str(st, e.kind) == "FRICTION" { card_idx.push(i); }
    }
    if card_idx.len < cap {
        var prop_idx: i64[>..] = [];
        var prop_dis: f64[>..] = [];
        for i in 0..st.entities.len {
            let e = st.entities[i];
            if sdlc_str(st, e.kind) != "REQ" || sdlc_str(st, e.status) != "PROPOSED" { continue; }
            var dup = false;
            for c in card_idx { if c == i { dup = true; break; } }
            if dup { continue; }
            let dsc = sdlc_meta_card_disagree(cw, sdlc_str(st, e.id), sdlc_str(st, e.cone), e.rework, st.open_c0_friction);
            prop_idx.push(i);
            prop_dis.push(dsc);
        }
        if anchor_ok && prop_idx.len > 1 {
            for a in 1..prop_idx.len {
                let ki = prop_idx[a]; let kd = prop_dis[a];
                var b = a - 1;
                while b >= 0 && prop_dis[b] < kd {
                    prop_idx[b + 1] = prop_idx[b];
                    prop_dis[b + 1] = prop_dis[b];
                    b -= 1;
                }
                prop_idx[b + 1] = ki;
                prop_dis[b + 1] = kd;
            }
        }
        for pi in prop_idx {
            if card_idx.len >= cap { break; }
            card_idx.push(pi);
        }
    }
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"ask\",\"max_per_phase\":", cap,
               ",\"layer_m\":{\"tactic\":\"", gfork_opt::meta_tactic_name(cw.layer_m.active_tactic),
               "\",\"hp_rev\":", cw.layer_m.hp.hp_rev,
               ",\"cal_ok\":", if cw.layer_m.ood_cal_ok { "true" } else { "false" },
               ",\"disagree_active\":", if anchor_ok { "true" } else { "false" },
               ",\"ood_auroc\":");
        json::format_number(out, cw.layer_m.ood_auroc);
        out.append(",\"ood_brier\":"); json::format_number(out, cw.layer_m.ood_brier);
        out.append(",\"ood_ece\":"); json::format_number(out, cw.layer_m.ood_ece);
        format(out, ",\"ood_n\":", cw.layer_m.ood_n, "},\"cards\":[");
        for k in 0..card_idx.len {
            if k > 0 { out.push(','); }
            let e = st.entities[card_idx[k]];
            let eid = sdlc_str(st, e.id);
            let ec = sdlc_str(st, e.cone);
            let dsc = sdlc_meta_card_disagree(cw, eid, ec, e.rework, st.open_c0_friction);
            var adv_line: u8[>..] = [];
            sdlc_meta_format_advisory(cw, eid, ec, e.rework, st.open_c0_friction, adv_line);
            format(out, "{\"n\":", k + 1, ",\"id\":");
            json::format_string(out, eid);
            out.append(",\"kind\":"); json::format_string(out, sdlc_str(st, e.kind));
            out.append(",\"title\":"); json::format_string(out, sdlc_str(st, e.title));
            out.append(",\"disagree\":"); json::format_number(out, dsc);
            format(out, ",\"disagree_active\":", if anchor_ok { "true" } else { "false" });
            out.append(",\"advisory\":"); json::format_string(out, adv_line[..]);
            out.append(",\"prompt\":\"apply or drop with reason\"");
            out.push('}');
        }
        out.append("]}\n");
    } else {
        format(out, "gmem sdlc ask (<= ", cap, " Decision Card(s)/phase):\n");
        if card_idx.len == 0 {
            out.append("  (none pending — queue clear)\n");
            let ni = sdlc_pick_next_contracted(st);
            if ni >= 0 {
                let ne = st.entities[ni];
                var adv_line: u8[>..] = [];
                sdlc_meta_format_advisory(cw, sdlc_str(st, ne.id), sdlc_str(st, ne.cone), ne.rework, st.open_c0_friction, adv_line);
                format(out, "  advisory[", sdlc_str(st, ne.id), "]: ", adv_line[..], "\n");
            }
        }
        for k in 0..card_idx.len {
            let e = st.entities[card_idx[k]];
            let eid = sdlc_str(st, e.id);
            let ec = sdlc_str(st, e.cone);
            let dsc = sdlc_meta_card_disagree(cw, eid, ec, e.rework, st.open_c0_friction);
            var adv_line: u8[>..] = [];
            sdlc_meta_format_advisory(cw, eid, ec, e.rework, st.open_c0_friction, adv_line);
            format(out, "  [", k + 1, "] ", eid, " (", sdlc_str(st, e.kind), "/",
                   sdlc_str(st, e.status), "): ", sdlc_str(st, e.title), "\n      ", adv_line[..]);
            if anchor_ok {
                format(out, " disagree=", ((dsc * 100.0 + 0.5) as! i64), "%\n");
            } else {
                out.append(" disagree=OFF\n");
            }
        }
    }
    return 0;
}

// Single-pass scan of `.gfork/episodes.roots.jsonl` for `ticket_id`: finds the latest `PRE` seal hash,
// whether a `POST` seal already settled that `PRE`, and its settled outcome & hash (prevents duplicate PRE/POST!).
fn sdlc_meta_scan_ticket_seal(root_dir: const u8[:], ticket_id: const u8[:],
                              out_pre_hex: u8[>..]&, out_has_post: bool&,
                              out_post_oc: i64&, out_post_hex: u8[>..]&) -> bool {
    out_pre_hex.clear();
    out_has_post = false;
    out_post_oc = -1;
    out_post_hex.clear();
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var rpath: u8[>..] = [];
    fs::join(rpath, sroot[..], ".gfork/episodes.roots.jsonl");
    var raw: u8[>..] = [];
    if !read_file(rpath[..], raw) || raw.len < 4 { return false; }
    each_split(raw[..], '\n') { ln =>
        let t = trim(ln);
        if t.len >= 4 && t[0] == '{' {
            var jr = json::reader(t);
            var ph: u8[>..] = []; var tk: u8[>..] = []; var sh: u8[>..] = []; var pre_h: u8[>..] = [];
            var oc: i64 = -1;
            var sc: u8[>..] = [];
            json::each_member(jr) { k =>
                if k == "phase" { sc.clear(); ph.clear(); ph.append(json::read_string(jr, sc)); }
                else if k == "ticket" { sc.clear(); tk.clear(); tk.append(json::read_string(jr, sc)); }
                else if k == "seal_hash" { sc.clear(); sh.clear(); sh.append(json::read_string(jr, sc)); }
                else if k == "pre_hash" { sc.clear(); pre_h.clear(); pre_h.append(json::read_string(jr, sc)); }
                else if k == "outcome" { oc = json::read_int(jr); }
                else { json::skip(jr); }
            };
            if json::finish(jr) && tk[..] == ticket_id && sh.len == 64 {
                if ph[..] == "PRE" {
                    out_pre_hex.clear();
                    out_pre_hex.append(sh[..]);
                    out_has_post = false;
                    out_post_oc = -1;
                    out_post_hex.clear();
                } else if ph[..] == "POST" && out_pre_hex.len == 64 && pre_h[..] == out_pre_hex[..] {
                    out_has_post = true;
                    out_post_oc = oc;
                    out_post_hex.clear();
                    out_post_hex.append(sh[..]);
                }
            }
        }
    };
    return out_pre_hex.len == 64;
}

// Finds the latest `PRE` seal hash for `ticket_id` in `.gfork/episodes.roots.jsonl` (returns `""` if absent).
fn sdlc_meta_find_latest_pre(root_dir: const u8[:], ticket_id: const u8[:], out_pre_hex: u8[>..]&) -> bool {
    var hp = false;
    var poc: i64 = -1;
    var phex: u8[>..] = [];
    return sdlc_meta_scan_ticket_seal(root_dir, ticket_id, out_pre_hex, hp, poc, phex);
}

// Live `PRE` shadow seal hook (lock-serialized scan->seal, deduplicated per unsettled ticket!).
fn sdlc_meta_seal_pre(root_dir: const u8[:], ticket_id: const u8[:], cone: const u8[:],
                      rework: i64, friction_cnt: i64, out_pre_hex: u8[>..]&) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    var has_post = false;
    var post_oc: i64 = -1;
    var post_hex: u8[>..] = [];
    if sdlc_meta_scan_ticket_seal(sroot[..], ticket_id, out_pre_hex, has_post, post_oc, post_hex) && !has_post {
        return true;
    }
    var cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(sroot[..], cw);
    var bpl: f64 = 0.0; var cnb: f64 = 0.0; var churn: f64 = 0.0;
    var feats: f64[8] = [0.0; 8];
    var mi: f64 = 0.0; var gden: f64 = 0.0;
    sdlc_meta_extract_feats(ticket_id, cone, rework, friction_cnt, bpl, cnb, churn, feats, mi, gden);
    let pk, pc, pm = ensemble_predict3(cw, bpl, cnb, churn, feats, mi, gden, cw.layer_m.hp.feat_mask);
    return append_episode_root_seal_unlocked(sroot[..], "PRE", ticket_id, pk, pc, pm, -1, 0, "", out_pre_hex);
}

// Live `POST` shadow settlement + online NLMS weight update (deduplicated per `(ticket, pre_hash, outcome)`!).
// Fixes the live double-POST bug where `verify` + `merge` updated weights twice for every ticket!
// Scans `.gfork/episodes/*.jsonl` to detect whether `ticket_id` hit a pre-intervention failure
// (`verify_round`/`mutate_round` `FAIL` or `friction`) — sticky across ticket lifetime (never reset!).
// Prevents performative unlearning (`w_sec < 0`) when implementors fix pre-merge hazards before `merge=PASS`.
fn sdlc_meta_ticket_had_pre_fail(root_dir: const u8[:], ticket_id: const u8[:]) -> bool {
    if ticket_id.len == 0 { return false; }
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    if !is_dir(ep_dir[..]) { return false; }
    var listing: u8[>..] = [];
    if !list_dir(ep_dir[..], listing) { return false; }
    var files: (const u8[:])[>..] = [];
    each_split(listing[..], '\n') { nm =>
        let t = trim(nm);
        if ends_with(t, ".jsonl") { files.push(t); }
    };
    if files.len > 1 {
        for i in 1..files.len {
            let key = files[i];
            var j = i - 1;
            while j >= 0 && ep_name_gt(files[j], key) { files[j + 1] = files[j]; j -= 1; }
            files[j + 1] = key;
        }
    }
    var had_fail = false;
    var fp: u8[>..] = [];
    var raw: u8[>..] = [];
    for fnm in files {
        fp.clear(); fs::join(fp, ep_dir[..], fnm);
        raw.clear();
        if !read_file(fp[..], raw) { continue; }
        each_split(raw[..], '\n') { ln =>
            let t = trim(ln);
            if t.len >= 4 && t[0] == '{' && find_bytes(t, ticket_id) >= 0 {
                var jr = json::reader(t);
                var op: u8[>..] = []; var rid: u8[>..] = []; var verd: u8[>..] = []; var sc: u8[>..] = [];
                json::each_member(jr) { k =>
                    if k == "op" { sc.clear(); op.clear(); op.append(json::read_string(jr, sc)); }
                    else if k == "req_id" { sc.clear(); rid.clear(); rid.append(json::read_string(jr, sc)); }
                    else if k == "verdict" { sc.clear(); verd.clear(); verd.append(json::read_string(jr, sc)); }
                    else { json::skip(jr); }
                };
                if json::finish(jr) && rid[..] == ticket_id {
                    // Sticky pre-intervention hazard flag: ticket IDs are unique, and live `gmem sdlc verify`/`merge`
                    // appends `verify VERIFIED`/`merge MERGED` BEFORE calling `sdlc_meta_settle_post` — never reset!
                    let is_pre_fail = (op[..] == "friction") ||
                        ((op[..] == "verify_round" || op[..] == "mutate_round") && verd[..] == "FAIL");
                    if is_pre_fail { had_fail = true; }
                }
            }
        };
    }
    return had_fail;
}

fn sdlc_meta_settle_post(root_dir: const u8[:], ticket_id: const u8[:], cone: const u8[:],
                         rework: i64, friction_cnt: i64, outcome: i64, blame_mask: u32,
                         is_teach: bool, out_seal_hex: u8[>..]&,
                         ips_w: f64 = 1.0, pre_interv_fail: bool = false) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    var oc: i64 = if outcome != 0 || pre_interv_fail { 1 } else { 0 };
    if oc == 0 && sdlc_meta_ticket_had_pre_fail(sroot[..], ticket_id) {
        oc = 1;
    }
    let eff_ips = if is_finite(ips_w) { clamp(ips_w, 1.0, IPS_MAX_WEIGHT) } else { 1.0 };
    var pre_hex: u8[>..] = [];
    var has_post = false;
    var post_oc: i64 = -1;
    var post_hex: u8[>..] = [];
    let has_pre = sdlc_meta_scan_ticket_seal(sroot[..], ticket_id, pre_hex, has_post, post_oc, post_hex);
    if has_pre && has_post {
        // Idempotent anti-hindsight deduplication: this `(ticket, pre_hash)` is already settled!
        // A new rework cycle must seal a fresh `PRE` (via `claim`/`submit`) before settling again.
        out_seal_hex.clear();
        out_seal_hex.append(post_hex[..]);
        if is_teach {
            var cw_t = ConsultantWeights {};
            let _ = sdlc_meta_load_weights(sroot[..], cw_t);
            cw_t.crown.teach_count += 1;
            let _ = sdlc_meta_save_weights_unlocked(sroot[..], cw_t);
        }
        return true;
    }
    var cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(sroot[..], cw);
    var bpl: f64 = 0.0; var cnb: f64 = 0.0; var churn: f64 = 0.0;
    var feats: f64[8] = [0.0; 8];
    var mi: f64 = 0.0; var gden: f64 = 0.0;
    sdlc_meta_extract_feats(ticket_id, cone, rework, friction_cnt, bpl, cnb, churn, feats, mi, gden);
    let pk, pc, pm = ensemble_predict3(cw, bpl, cnb, churn, feats, mi, gden, cw.layer_m.hp.feat_mask);
    if !has_pre {
        let _ = append_episode_root_seal_unlocked(sroot[..], "PRE", ticket_id, pk, pc, pm, -1, 0, "", pre_hex);
    }
    let ok = append_episode_root_seal_unlocked(sroot[..], "POST", ticket_id, pk, pc, pm, oc, blame_mask, pre_hex[..], out_seal_hex);
    let hp = cw.layer_m.hp;
    if mixview_anchor_valid(cw) {
        let p_froz = silicon_crown_predict_anchor(cw.crown, feats, hp.feat_mask);
        mixview_hedge_update(cw.layer_m, pc, p_froz, oc);
    }
    ensemble_update3(cw, bpl, cnb, churn, feats, mi, gden, oc, hp, is_teach, eff_ips);
    let _ = sdlc_meta_save_weights_unlocked(sroot[..], cw);
    return ok;
}

// Records a Tier-3 human steer/charter teach anchor without distorting ticket failure base rate.
fn sdlc_meta_record_teach(root_dir: const u8[:]) -> bool {
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return false; }
    var ltok: u8[>..] = [];
    var lwait: i64 = 0;
    if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) { return false; }
    defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
    var cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(sroot[..], cw);
    cw.crown.teach_count += 1;
    return sdlc_meta_save_weights_unlocked(sroot[..], cw);
}

pure fn ep_name_gt(a: const u8[:], b: const u8[:]) -> bool {
    let n = min(a.len, b.len);
    for i in 0..n {
        if a[i] != b[i] { return a[i] > b[i]; }
    }
    return a.len > b.len;
}

pure fn meta_feat_name(idx: i64) -> const u8[:] {
    if idx == 0 { return "bpl"; }
    if idx == 1 { return "cnb"; }
    if idx == 2 { return "churn"; }
    if idx == 3 { return "cpp"; }
    if idx == 4 { return "sec"; }
    if idx == 5 { return "tla"; }
    if idx == 6 { return "gpu"; }
    return "prior_fail";
}

fn append_milli_01(out: u8[>..]&, v: f64) {
    let m = ((clamp(if is_finite(v) { v } else { 0.0 }, 0.0, 1.0) * 1000.0 + 0.5) as! i64);
    let whole = m / 1000;
    let frac = m % 1000;
    format(out, whole, ".");
    if frac < 100 { out.push('0'); }
    if frac < 10 { out.push('0'); }
    format(out, frac);
}

// Concise, non-blocking 1-line advisory for `gmem wake` / `gmem sdlc claim` / `gmem sdlc ask`:
// reports top risk score, 1-line feature attribution, active Layer-M tactic & hp_rev, and blind-OOD calibration health.
// 0% soundness trust, strictly advisory, NEVER blocks or rejects!
fn sdlc_meta_format_advisory(cw: const ConsultantWeights&, ticket_id: const u8[:], cone: const u8[:],
                             rework: i64, friction_cnt: i64, out: u8[>..]&) {
    out.clear();
    var bpl: f64 = 0.0; var cnb: f64 = 0.0; var churn: f64 = 0.0;
    var feats: f64[8] = [0.0; 8];
    var mi: f64 = 0.0; var gden: f64 = 0.0;
    sdlc_meta_extract_feats(ticket_id, cone, rework, friction_cnt, bpl, cnb, churn, feats, mi, gden);
    let fmask = cw.layer_m.hp.feat_mask;
    let pk, pc, pm = ensemble_predict3(cw, bpl, cnb, churn, feats, mi, gden, fmask);
    let top_risk = max(pk, max(pc, pm));
    let top_name: const u8[:] = if pc >= pk && pc >= pm { "CROWN" } else if pk >= pm { "KOLMO" } else { "META" };

    // Top-3 signed CAUSAL feature attributions (`fmask & CAUSAL_ATTR_MASK` — Strategic Opacity hides gameable
    // non-causal proxies `bpl`/`cnb`/`gden` from printed `attr=` while keeping them active inside `risk=`).
    let attr_mask = fmask & CAUSAL_ATTR_MASK;
    var contrib: f64[8] = [0.0; 8];
    var order: i64[8] = [0, 1, 2, 3, 4, 5, 6, 7];
    for i in 0..8 {
        if (attr_mask & ((1 as u32) << (i as u32))) != 0 {
            contrib[i] = cw.crown.w[i] * feats[i];
        }
    }
    for i in 1..8 {
        let ki = order[i];
        let kv = abs(contrib[ki]);
        var j = i - 1;
        while j >= 0 && abs(contrib[order[j]]) < kv {
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = ki;
    }

    let cal_tag: const u8[:] =
        if cw.layer_m.ood_n < 20 { "UNWARMED" }
        else if cw.layer_m.ood_cal_ok { "OK" }
        else { "UNCAL" };

    let r_pct = ((top_risk * 100.0 + 0.5) as! i64);
    let k_pct = ((pk * 100.0 + 0.5) as! i64);
    let c_pct = ((pc * 100.0 + 0.5) as! i64);
    let m_pct = ((pm * 100.0 + 0.5) as! i64);
    format(out, "risk=", r_pct, "%(", top_name, " K=", k_pct, "%/C=", c_pct, "%/M=", m_pct, "%) attr=");
    var emitted: i64 = 0;
    for k in 0..8 {
        if emitted >= 3 { break; }
        let fi = order[k];
        let cv = contrib[fi];
        if !is_finite(cv) || abs(cv) < 0.005 { continue; }
        if emitted > 0 { out.push(','); }
        let cm = ((abs(cv) * 100.0 + 0.5) as! i64);
        format(out, if cv >= 0.0 { "+" } else { "-" }, meta_feat_name(fi), "(", cm, ")");
        emitted += 1;
    }
    if emitted == 0 { out.append("base"); }
    format(out, " layerM=", gfork_opt::meta_tactic_name(cw.layer_m.active_tactic),
           " hp=r", cw.layer_m.hp.hp_rev, " teach=", cw.crown.teach_count,
           " cal=", cal_tag, "(auc=");
    append_milli_01(out, cw.layer_m.ood_auroc);
    out.append(",br="); append_milli_01(out, cw.layer_m.ood_brier);
    out.append(",ece="); append_milli_01(out, cw.layer_m.ood_ece);
    format(out, ",n=", cw.layer_m.ood_n, ")");
    if mixview_anchor_valid(cw) {
        let p_froz = silicon_crown_predict_anchor(cw.crown, feats, fmask);
        let p_mix = mixview_predict(cw, pc, p_froz);
        format(out, " mix=", ((p_mix * 100.0 + 0.5) as! i64), "%");
    }
    if cw.layer_m.merges_since_tune >= 25 {
        out.append(" tune_stale(run: gmem sdlc tune)");
    }
}

// ============================================================================
// Track 54B (`54B-META-TUNER`): Chronological Blind-OOD Dataset Loader,
// 5-Tactic Executable Suite, Honest Metrics, MF-MOBO/SepCmaEs Tuner & Ratchet
// ============================================================================

struct EpisodeRow {
    ticket_id:  u8[64] = [0; 64],
    ticket_len: i32    = 0,
    bpl:        f64    = 0.0,
    cnb:        f64    = 0.0,
    churn:      f64    = 0.0,
    feats:      f64[8] = [0.0; 8],
    mi:         f64    = 0.0,
    gden:       f64    = 0.0,
    label:      i32    = 0,
    is_teach:   bool   = false,
    blame_mask: u32    = 0,
    source:     u8     = 0, // 0=episode, 1=sdlc_tombstone, 2=git_commit
    ips_w:      f64    = 1.0,
}

struct TacticMetrics {
    tactic_id:         i32           = 1,
    n_eval:            i64           = 0,
    n_pos:             i64           = 0,
    auroc:             f64           = 0.5,
    brier:             f64           = 0.25,
    ece:               f64           = 0.0,
    max_group_ece:     f64           = 0.0,
    mag_savi_w:        f64           = 1.0,
    raw_mdl_gain_bits: f64           = 0.0,
    model_bytes:       i64           = 0,
    complexity_bits:   f64           = 0.0,
    net_mdl_gain_bits: f64           = 0.0,
    avg_lat_us:        f64           = 0.0,
    action:            HarnessAction = HarnessAction.Keep,
    pruned_by_ratchet: bool          = false,
    switched_out:      bool          = false,
    n_blocks:          i64           = 0,
    block_brier:       f64[16]       = [0.25; 16],
    block_mdl:         f64[16]       = [0.0; 16],
}

const BCE_MAX_DIFF_BITS: f64 = 13.3;

pure fn bce_bits(p: f64, y: f64) -> f64 {
    let pc = clamp(if is_finite(p) { p } else { 0.5 }, 1e-4, 1.0 - 1e-4);
    let ln2 = 0.6931471805599453;
    return -(y * log(pc) + (1.0 - y) * log(1.0 - pc)) / ln2;
}

// Exact O(N log N) Mann-Whitney U AUROC (bottom-up merge sort + exact midrank ties; NaN-safe!).
fn compute_auroc(preds: const f64[:], labels: const i32[:]) -> f64 {
    let n = min(preds.len, labels.len);
    if n <= 1 { return 0.5; }
    var vals: f64[>..] = [];
    var idx: i64[>..] = [];
    var tmp: i64[>..] = [];
    vals.resize(n, 0.5);
    idx.resize(n, 0);
    tmp.resize(n, 0);
    var n_pos: i64 = 0;
    for i in 0..n {
        vals[i] = if is_finite(preds[i]) { preds[i] } else { 0.5 };
        idx[i] = i;
        if labels[i] != 0 { n_pos += 1; }
    }
    let n_neg = n - n_pos;
    if n_pos == 0 || n_neg == 0 { return 0.5; }
    // Bottom-up stable merge sort on `vals[idx[k]]` ascending -> O(N log N), 0 recursion!
    var width: i64 = 1;
    while width < n {
        var lo: i64 = 0;
        while lo < n {
            let mid = min(lo + width, n);
            let hi = min(lo + 2 * width, n);
            var a = lo;
            var b = mid;
            var k = lo;
            while a < mid && b < hi {
                if vals[idx[a]] <= vals[idx[b]] { tmp[k] = idx[a]; a += 1; }
                else { tmp[k] = idx[b]; b += 1; }
                k += 1;
            }
            while a < mid { tmp[k] = idx[a]; a += 1; k += 1; }
            while b < hi { tmp[k] = idx[b]; b += 1; k += 1; }
            for m in lo..hi { idx[m] = tmp[m]; }
            lo = hi;
        }
        width *= 2;
    }
    var rank_sum_pos: f64 = 0.0;
    var i: i64 = 0;
    while i < n {
        var j = i + 1;
        let vi = vals[idx[i]];
        while j < n && vals[idx[j]] == vi { j += 1; }
        let avg_rank = 0.5 * ((i + 1) + j); // 1-indexed midrank across tie group [i..j)
        for t in i..j {
            if labels[idx[t]] != 0 { rank_sum_pos += avg_rank; }
        }
        i = j;
    }
    let u = rank_sum_pos - (n_pos * (n_pos + 1)) * 0.5;
    return clamp(u / ((n_pos as f64) * n_neg), 0.0, 1.0);
}

// Canonical fail-closed calibration gate shared by `eval_tactic`, `tune_report`, `replay_episodes`, & `load_weights`.
pure fn sdlc_meta_cal_ok(n_eval: i64, ece: f64, max_group_ece: f64, auroc: f64) -> bool {
    return n_eval >= 20 && is_finite(ece) && ece <= 0.12 &&
           is_finite(max_group_ece) && max_group_ece <= 0.18 &&
           is_finite(auroc) && auroc >= 0.55;
}

// Canonical fail-closed Holdout Brier + Subgroup Multicalibration gate (`54A-META-PERFORMATIVE-MULTICAL-DTACI`).
pure fn sdlc_meta_holdout_accept(ref_brier: f64, ref_grp_ece: f64,
                                 cand_brier: f64, cand_grp_ece: f64) -> bool {
    if !is_finite(cand_brier) || !is_finite(cand_grp_ece) { return false; }
    if is_finite(ref_brier) && cand_brier > ref_brier + 1e-6 { return false; }
    let grp_regressed = cand_grp_ece > 0.18 &&
                        (!is_finite(ref_grp_ece) || ref_grp_ece <= 0.18 || cand_grp_ece > ref_grp_ece + 1e-6);
    return !grp_regressed;
}

// `nbins`-bin Expected Calibration Error (default 10-bin, NaN-safe!).
fn compute_ece(preds: const f64[:], labels: const i32[:], nbins: i64 = 10) -> f64 {
    let n = min(preds.len, labels.len);
    if n <= 0 { return 0.0; }
    let nb = clamp(nbins, 1, 10);
    var cnt: i64[10] = [0; 10];
    var psum: f64[10] = [0.0; 10];
    var ysum: f64[10] = [0.0; 10];
    for i in 0..n {
        let p = clamp(if is_finite(preds[i]) { preds[i] } else { 0.5 }, 0.0, 1.0);
        let b = clamp((p * nb) as i64, 0, nb - 1);
        cnt[b] += 1;
        psum[b] += p;
        ysum[b] += if labels[i] != 0 { 1.0 } else { 0.0 };
    }
    var ece: f64 = 0.0;
    for b in 0..nb {
        if cnt[b] > 0 {
            ece += abs(psum[b] - ysum[b]) / n;
        }
    }
    return ece;
}

// `54A-META-PERFORMATIVE-MULTICAL-DTACI` (`EXP-GT3.1`): 0-param 5-group domain subgroup ECE
// (`cpp`, `sec`, `tla`, `gpu`, `other`) with adaptive binning `clamp(m/16, 1, 10)` so small subgroups
// avoid 10-bin finite-sample inflation while opposite-sign subgroup bias always trips `> 0.18`!
fn compute_max_group_ece(preds: const f64[:], labels: const i32[:],
                         rows: const EpisodeRow[:], eval_start: i64 = 0,
                         min_group_n: i64 = 8) -> f64 {
    let n = min(preds.len, labels.len);
    if n <= 0 || eval_start < 0 || eval_start + n > rows.len { return 0.0; }
    let min_n = max(1, min_group_n);
    var max_ge: f64 = 0.0;
    var gp: f64[>..] = [];
    var gl: i32[>..] = [];
    for g in 0..5 {
        gp.clear();
        gl.clear();
        for ei in 0..n {
            let r = rows[eval_start + ei];
            let in_g = if g == 0 { r.feats[3] > 0.5 }
                       else if g == 1 { r.feats[4] > 0.5 }
                       else if g == 2 { r.feats[5] > 0.5 }
                       else if g == 3 { r.feats[6] > 0.5 }
                       else { !(r.feats[3] > 0.5 || r.feats[4] > 0.5 || r.feats[5] > 0.5 || r.feats[6] > 0.5) };
            if in_g {
                gp.push(preds[ei]);
                gl.push(labels[ei]);
            }
        }
        if gp.len >= min_n {
            let ge = compute_ece(gp[..], gl[..], clamp(gp.len / 16, 1, 10));
            if ge > max_ge { max_ge = ge; }
        }
    }
    return max_ge;
}

pure fn has_ci_sub(hay: const u8[:], needle_lower: const u8[:]) -> bool {
    if needle_lower.len == 0 || hay.len < needle_lower.len { return false; }
    let lim = hay.len - needle_lower.len + 1;
    for i in 0..lim {
        var ok = true;
        for j in 0..needle_lower.len {
            let c = hay[i + j];
            let lc = if c >= 'A' && c <= 'Z' { c + 32 } else { c };
            if lc != needle_lower[j] { ok = false; break; }
        }
        if ok { return true; }
    }
    return false;
}

pure fn git_subject_is_fixup(subj: const u8[:]) -> bool {
    return has_ci_sub(subj, "fix") || has_ci_sub(subj, "bug") || has_ci_sub(subj, "revert") ||
           has_ci_sub(subj, "hotfix") || has_ci_sub(subj, "rework") || has_ci_sub(subj, "crash") ||
           has_ci_sub(subj, "leak") || has_ci_sub(subj, "race") || has_ci_sub(subj, "regress") ||
           has_ci_sub(subj, "p0");
}

// Parses a chronological `git log --reverse --format="COMMIT\t%H\t%ct\t%s" --numstat` dump into causal `EpisodeRow`s:
// features at commit `t` use STRICTLY commits `< t`; label `y_t = 1` iff fixup/bugfix/revert OR touched file
// undergoes high-churn follow-up edit within next `<= 3` commits (`Y_fix3`!).
fn sdlc_meta_load_git_episodes(git_tsv_path: const u8[:], max_commits: i64, out_rows: EpisodeRow[>..]&) -> i64 {
    var raw: u8[>..] = [];
    if git_tsv_path.len == 0 || !read_file(git_tsv_path, raw) || raw.len < 8 { return 0; }
    // Pass 1: parse commits & per-commit touched file hashes in chronological order.
    var c_is_fix: bool[>..] = [];
    var c_add: i64[>..] = [];
    var c_del: i64[>..] = [];
    var c_zstd_bpl: f64[>..] = [];
    var c_lines: i64[>..] = [];
    var c_files: i64[>..] = [];
    var c_has_cpp: bool[>..] = [];
    var c_has_std: bool[>..] = [];
    var c_has_sec: bool[>..] = [];
    var c_has_tla: bool[>..] = [];
    var c_has_gpu: bool[>..] = [];
    var c_f_off: i64[>..] = [];
    var c_f_len: i64[>..] = [];
    var f_hashes: u64[>..] = [];

    var cur_i: i64 = -1;
    each_split(raw[..], '\n') { ln_raw =>
        let ln = trim(ln_raw);
        if ln.len > 0 {
            if starts_with(ln, "COMMIT\t") {
                if max_commits > 0 && c_is_fix.len >= max_commits {
                    cur_i = -2;
                } else {
                    // Extract subject after 3rd tab (`COMMIT\tsha\tts\tsubj[\tzstd_bpl]`).
                    var tabs: i64 = 0;
                    var subj_off: i64 = ln.len;
                    var bpl_off: i64 = -1;
                    for i in 0..ln.len {
                        if ln[i] == '\t' {
                            tabs += 1;
                            if tabs == 3 { subj_off = i + 1; }
                            else if tabs == 4 { bpl_off = i + 1; break; }
                        }
                    }
                    let subj_end = if bpl_off > 0 { bpl_off - 1 } else { ln.len };
                    let subj = if subj_off < subj_end { ln[subj_off..subj_end] } else { "" };
                    var zbpl: f64 = -1.0;
                    if bpl_off > 0 && bpl_off < ln.len {
                        let bpl_s = trim(ln[bpl_off..]);
                        if bpl_s.len > 0 {
                            var jz = json::reader(bpl_s);
                            let zv = json::read_number(jz);
                            if json::finish(jz) && is_finite(zv) && zv >= 0.0 { zbpl = zv; }
                        }
                    }
                    cur_i = c_is_fix.len;
                    c_is_fix.push(git_subject_is_fixup(subj));
                    c_add.push(0);
                    c_del.push(0);
                    c_zstd_bpl.push(zbpl);
                    c_lines.push(0);
                    c_files.push(0);
                    c_has_cpp.push(false);
                    c_has_std.push(false);
                    c_has_sec.push(false);
                    c_has_tla.push(false);
                    c_has_gpu.push(false);
                    c_f_off.push(f_hashes.len);
                    c_f_len.push(0);
                }
            } else if cur_i >= 0 {
                // Numstat line: `<add>\t<del>\t<path>`
                let t1 = find_byte(ln, '\t');
                if t1 > 0 && t1 + 1 < ln.len {
                    let t2_rel = find_byte(ln[(t1 + 1)..], '\t');
                    if t2_rel > 0 {
                        let t2 = t1 + 1 + t2_rel;
                        let add_n, ok_a = parse_int(ln[..t1]);
                        let del_n, ok_d = parse_int(ln[(t1 + 1)..t2]);
                        let fpath = trim(ln[(t2 + 1)..]);
                        if fpath.len > 0 {
                            let an = if ok_a { max(0, add_n) } else { 0 };
                            let dn = if ok_d { max(0, del_n) } else { 0 };
                            c_add[cur_i] += an;
                            c_del[cur_i] += dn;
                            c_lines[cur_i] += an + dn;
                            c_files[cur_i] += 1;
                            let dm = sdlc_meta_domain_mask(fpath);
                            if (dm & 1) != 0 { c_has_cpp[cur_i] = true; }
                            if (dm & 2) != 0 { c_has_std[cur_i] = true; }
                            if (dm & 4) != 0 { c_has_sec[cur_i] = true; }
                            if (dm & 8) != 0 { c_has_tla[cur_i] = true; }
                            if (dm & 16) != 0 { c_has_gpu[cur_i] = true; }
                            f_hashes.push(fnv1a_64(fpath));
                            c_f_len[cur_i] += 1;
                        }
                    }
                }
            }
        }
    };

    // Pass 2 (`54A-0-META-SIGNAL`): strictly causal 3-step delayed `fix_ema` + `del_ratio` + real `zstd_bpl`!
    // Drops noisy `prior_touches`/`dir_spread`/`branch_den`; preserves all 4 subsystem flags (`cpp/sec/tla/gpu`).
    let nc = c_is_fix.len;
    var c_yfix3: bool[>..] = [];
    c_yfix3.resize(nc, false);
    var file_fix_ema = dictionary<u64, f64> {};
    var glob_fix_ema: f64 = 0.0;
    var added: i64 = 0;
    for i in 0..nc {
        // Release commit `i - 4` strictly AFTER its 3-commit `Y_fix3` window `{i-3, i-2, i-1}` closed BEFORE `i` (0 lookahead!).
        if i >= 4 {
            let p_idx = i - 4;
            if c_files[p_idx] > 0 {
                let y_old: f64 = if c_yfix3[p_idx] { 1.0 } else { 0.0 };
                glob_fix_ema = 0.70 * glob_fix_ema + 0.30 * y_old;
                let pfo = c_f_off[p_idx];
                let pfl = c_f_len[p_idx];
                for k in 0..pfl {
                    let fh = f_hashes[pfo + k];
                    let prev_e = file_fix_ema.get(fh) ?? 0.0;
                    let _ = insert(file_fix_ema, fh, 0.70 * prev_e + 0.30 * y_old);
                }
            }
        }
        // Check Y_fix3: does any touched file get edited in a fixup commit within next <= 3 commits?
        let fo = c_f_off[i];
        let fl = c_f_len[i];
        var y_fix3 = c_is_fix[i];
        if !y_fix3 && fl > 0 {
            let end_j = min(nc, i + 4);
            for j in (i + 1)..end_j {
                if !c_is_fix[j] { continue; }
                let jfo = c_f_off[j];
                let jfl = c_f_len[j];
                for k in 0..fl {
                    let fh = f_hashes[fo + k];
                    for m in 0..jfl {
                        if f_hashes[jfo + m] == fh { y_fix3 = true; break; }
                    }
                    if y_fix3 { break; }
                }
                if y_fix3 { break; }
            }
        }
        c_yfix3[i] = y_fix3;

        let nf = c_files[i];
        if nf == 0 { continue; }
        var sum_ema: f64 = 0.0;
        var hits_ema: i64 = 0;
        for k in 0..fl {
            let fh = f_hashes[fo + k];
            let fe = file_fix_ema.get(fh);
            if fe != null { sum_ema += fe; hits_ema += 1; }
        }
        let fix_ema = if hits_ema > 0 { sum_ema / hits_ema } else { glob_fix_ema };
        let del_ratio = c_del[i] / max(1.0, (c_add[i] + c_del[i]) as f64);
        let bpl = if c_zstd_bpl[i] >= 0.0 {
            clamp(c_zstd_bpl[i], 0.05, 1.5)
        } else {
            clamp(log(1.0 + c_lines[i]) * 0.16 + (if c_has_cpp[i] { 0.30 } else { 0.0 }), 0.05, 1.5)
        };
        let cnb = clamp(del_ratio * 0.85 + (if c_has_std[i] { 0.25 } else { 0.0 }) + (if nf > 1 { 0.15 } else { 0.05 }), 0.05, 1.5);
        let churn = clamp(fix_ema * 1.15, 0.0, 2.0);
        let mi = clamp(0.25 + del_ratio * 0.35 + (if c_has_sec[i] { 0.30 } else { 0.0 }) +
                       (if c_has_cpp[i] { 0.25 } else { 0.0 }) + fix_ema * 0.45, 0.1, 1.5);
        let gden = clamp(0.20 + del_ratio * 0.40 + (if c_has_tla[i] || c_has_gpu[i] { 0.25 } else { 0.0 }), 0.1, 1.5);
        var row = EpisodeRow {
            bpl: bpl, cnb: cnb, churn: churn,
            mi: mi, gden: gden,
            label: if y_fix3 { 1 } else { 0 },
            is_teach: false,
            blame_mask: if y_fix3 { BLAME_VERDICT } else { 0 },
            source: 2,
        };
        row.feats[0] = bpl;
        row.feats[1] = cnb;
        row.feats[2] = churn;
        row.feats[3] = if c_has_cpp[i] { 1.0 } else { 0.0 };
        row.feats[4] = if c_has_sec[i] { 1.0 } else { 0.0 };
        row.feats[5] = if c_has_tla[i] { 1.0 } else { 0.0 };
        row.feats[6] = if c_has_gpu[i] { 1.0 } else { 0.0 };
        row.feats[7] = clamp(fix_ema, 0.0, 1.0);
        out_rows.push(row);
        added += 1;
    }
    return added;
}

// Loads `.gfork/episodes/*.jsonl` in strict chronological order, enriched with REAL cones from `.gfork/sdlc.jsonl`,
// deduplicating `merge` after clean `verify`, wiring all Tier-3 human teaches, and capturing real negative labels!
fn sdlc_meta_load_live_episodes(root_dir: const u8[:], out_rows: EpisodeRow[>..]&,
                                out_deduped: i64&, out_charter_teaches: i64&,
                                out_total_teaches: i64&) -> i64 {
    out_deduped = 0;
    out_charter_teaches = 0;
    out_total_teaches = 0;
    var sdlc_st = SdlcState {};
    let has_sdlc = sdlc_load_state(root_dir, sdlc_st);
    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return 0; }

    var ep_dir: u8[>..] = [];
    fs::join(ep_dir, sroot[..], ".gfork/episodes");
    var flist: u8[>..] = [];
    var files: (const u8[:])[>..] = [];
    var fname_buf: u8[>..] = [];
    var f_offs: i64[>..] = [];
    var f_lens: i64[>..] = [];
    if list_dir(ep_dir[..], flist) {
        each_split(flist[..], '\n') { nm_raw =>
            let nm = trim(nm_raw);
            if ends_with(nm, ".jsonl") {
                f_offs.push(fname_buf.len);
                f_lens.push(nm.len);
                fname_buf.append(nm);
            }
        };
    }
    for i in 0..f_offs.len { files.push(fname_buf[f_offs[i]..f_offs[i] + f_lens[i]]); }
    if files.len > 1 {
        for i in 1..files.len {
            let key = files[i];
            var j = i - 1;
            while j >= 0 && ep_name_gt(files[j], key) { files[j + 1] = files[j]; j -= 1; }
            files[j + 1] = key;
        }
    }

    var prior_rework = dictionary<u64, i64> {};
    var prior_fric   = dictionary<u64, i64> {};
    var prior_sub_fail = dictionary<u64, i64> {};
    var prior_sub_tot  = dictionary<u64, i64> {};
    var settled_clean  = dictionary<u64, i64> {};
    var pre_interv_fail = dictionary<u64, i64> {};
    var delay_y: i32[3] = [0, 0, 0];
    var delay_sub: u64[3] = [0, 0, 0];
    var delay_cnt: i64 = 0;
    var live_fix_ema: f64 = 0.0;
    var sub_fix_ema = dictionary<u64, f64> {};
    var added: i64 = 0;
    var fp: u8[>..] = [];
    var raw: u8[>..] = [];
    for fnm in files {
        fp.clear();
        fs::join(fp, ep_dir[..], fnm);
        raw.clear();
        if !read_file(fp[..], raw) { continue; }
        each_split(raw[..], '\n') { ln =>
            let t = trim(ln);
            if t.len >= 4 && t[0] == '{' {
                var jr = json::reader(t);
                var op: u8[>..] = []; var req_id: u8[>..] = [];
                var verdict: u8[>..] = []; var t_tag: u8[>..] = [];
                var ep_cone: u8[>..] = [];
                var steer: i64 = 0;
                var ep_bmask: i64 = 0;
                var ep_zbpl: f64 = -1.0;
                var ep_dr: f64 = 0.0;
                var ep_spot = false;
                var ep_prop: f64 = 1.0;
                var sc: u8[>..] = [];
                json::each_member(jr) { k =>
                    if k == "op" { sc.clear(); op.clear(); op.append(json::read_string(jr, sc)); }
                    else if k == "req_id" { sc.clear(); req_id.clear(); req_id.append(json::read_string(jr, sc)); }
                    else if k == "verdict" { sc.clear(); verdict.clear(); verdict.append(json::read_string(jr, sc)); }
                    else if k == "teach_tag" { sc.clear(); t_tag.clear(); t_tag.append(json::read_string(jr, sc)); }
                    else if k == "cone" { sc.clear(); ep_cone.clear(); ep_cone.append(json::read_string(jr, sc)); }
                    else if k == "steer_tier" { steer = json::read_int(jr); }
                    else if k == "blame_mask" { ep_bmask = json::read_int(jr); }
                    else if k == "spot_checked" { ep_spot = json::read_bool(jr); }
                    else if k == "spot_propensity" {
                        let pv = json::read_number(jr);
                        if is_finite(pv) && pv > 0.0 && pv <= 1.0 { ep_prop = pv; }
                    } else if k == "zstd_bpl" {
                        let zv = json::read_number(jr);
                        if is_finite(zv) && zv >= 0.0 { ep_zbpl = zv; }
                    } else if k == "del_ratio" {
                        let dv = json::read_number(jr);
                        if is_finite(dv) && dv >= 0.0 { ep_dr = clamp(dv, 0.0, 1.0); }
                    } else { json::skip(jr); }
                };
                if json::finish(jr) && req_id.len > 0 {
                    let is_t = steer >= 3 || t_tag.len > 0;
                    if is_t { out_total_teaches += 1; }
                    // Charter edits, clean `apply:PASS` (pre-execution!), `revive`, and `swarm_land` velocity
                    // telemetry are NEVER ticket verification outcomes (prevents poisoning tune/replay with fake `0`!).
                    let is_steer_only = op[..] == "charter" || op[..] == "revive" || op[..] == "swarm_land" ||
                                        ((op[..] == "apply" || op[..] == "fold") && verdict[..] == "PASS");
                    if is_steer_only {
                        if is_t { out_charter_teaches += 1; }
                    } else {
                        let tk_h = fnv1a_64(req_id[..]);
                        let is_fail = verdict[..] == "FAIL" || verdict[..] == "REJECTED" || verdict[..] == "KILLED" ||
                                      verdict[..] == "DROPPED" || op[..] == "friction" || op[..] == "drop" || op[..] == "kill";
                        // Fix Bug #1 (`verify`+`merge` dedup) AND Performative Unlearning (`EXP-GT3.2`):
                        // skip ticket-level post-intervention clean settlements (`verify`/`merge`) once this ticket
                        // recorded a pre-intervention `FAIL`/`friction` (preserving per-diff `verify_round PASS` signals!).
                        let is_post_interv_clean = (op[..] == "verify" || op[..] == "merge") &&
                                                   !is_fail && (pre_interv_fail.get(tk_h) ?? 0) == 1;
                        if (op[..] == "merge" && (settled_clean.get(tk_h) ?? 0) == 1) || is_post_interv_clean {
                            out_deduped += 1;
                        } else {
                            let bmask: u32 = if ep_bmask > 0 { ep_bmask as! u32 }
                                             else if op[..] == "mutate_round" && is_fail { BLAME_MUTANT }
                                             else if op[..] == "friction" { BLAME_VERDICT }
                                             else { 0 };
                            let oc: i32 = if is_fail { 1 } else { 0 };
                            let ips_w: f64 = if ep_spot && ep_prop > 0.0 && ep_prop < 1.0 {
                                clamp(1.0 / ep_prop, 1.0, IPS_MAX_WEIGHT)
                            } else { 1.0 };

                            // Look up strictly pre-outcome entity metadata (`cone`, `title`) from SdlcState —
                            // NEVER use `op` or episode `stage="drop"` (zero target-proxy leakage!).
                            var real_cone: u8[>..] = [];
                            var real_title: u8[>..] = [];
                            if ep_cone.len > 0 { real_cone.append(ep_cone[..]); }
                            if has_sdlc && real_cone.len == 0 {
                                let first_c = find_byte(req_id[..], ',');
                                let lookup_id: const u8[:] = if first_c > 0 { trim(req_id[..first_c]) } else { req_id[..] };
                                let eidx = sdlc_find_entity(sdlc_st, lookup_id);
                                if eidx >= 0 {
                                    real_cone.append(sdlc_str(sdlc_st, sdlc_st.entities[eidx].cone));
                                    real_title.append(sdlc_str(sdlc_st, sdlc_st.entities[eidx].title));
                                }
                            }
                            let feat_src: const u8[:] = if real_cone.len > 0 { real_cone[..] } else if real_title.len > 0 { real_title[..] } else { req_id[..] };
                            let pr_rw: i64 = prior_rework.get(tk_h) ?? 0;
                            let pr_fr: i64 = prior_fric.get(tk_h) ?? 0;

                            // Coarse subsystem key derived ONLY from pre-outcome cone/title domain (zero `op` leak!).
                            var sub_id: u64 = 1;
                            if find_bytes(feat_src, "src/") >= 0 || has_ci_sub(feat_src, "compiler") || has_ci_sub(feat_src, "z3") { sub_id = 2; }
                            else if has_ci_sub(feat_src, "sec") || has_ci_sub(feat_src, "http") || has_ci_sub(feat_src, "tls") { sub_id = 3; }
                            else if has_ci_sub(feat_src, "tla") { sub_id = 4; }
                            else if has_ci_sub(feat_src, "gpu") || has_ci_sub(feat_src, "simd") { sub_id = 5; }
                            else if find_bytes(feat_src, "stdlib/") >= 0 { sub_id = 6; }
                            else if find_bytes(feat_src, "packages/") >= 0 { sub_id = 7; }
                            let sub_f: i64 = prior_sub_fail.get(sub_id) ?? 0;
                            let sub_t: i64 = prior_sub_tot.get(sub_id) ?? 0;
                            let sub_rate = (sub_f as f64) / max(1.0, sub_t as f64);
                            let caus_ema = sub_fix_ema.get(sub_id) ?? live_fix_ema;

                            var bpl: f64 = 0.0; var cnb: f64 = 0.0; var churn: f64 = 0.0;
                            var feats: f64[8] = [0.0; 8];
                            var mi: f64 = 0.0; var gden: f64 = 0.0;
                            sdlc_meta_extract_feats(req_id[..], feat_src, pr_rw, pr_fr, bpl, cnb, churn, feats, mi, gden,
                                                    ep_zbpl, caus_ema, ep_dr);
                            // Feature 7 carries strictly causal prior friction + causal subsystem prior failure rate!
                            feats[7] = clamp(feats[7] + sub_rate * 0.65, 0.0, 1.0);
                            if pr_rw == 0 && pr_fr == 0 && caus_ema <= 0.0 {
                                churn = clamp(sub_rate * 0.75, 0.0, 2.0);
                                feats[2] = churn;
                            }
                            var er = EpisodeRow {
                                bpl: bpl, cnb: cnb, churn: churn, feats: feats,
                                mi: mi, gden: gden, label: oc, is_teach: is_t, blame_mask: bmask, source: 0, ips_w: ips_w,
                            };
                            let tlen = min(req_id.len, 64);
                            for k in 0..tlen { er.ticket_id[k] = req_id[k]; }
                            er.ticket_len = tlen as! i32;
                            out_rows.push(er);
                            added += 1;

                            // Update strictly causal state AFTER emitting episode row!
                            if op[..] == "verify" && !is_fail {
                                let _ = insert(settled_clean, tk_h, 1);
                            } else if is_fail {
                                let _ = insert(settled_clean, tk_h, 0);
                                let _ = insert(prior_rework, tk_h, pr_rw + 1);
                                if op[..] == "verify_round" || op[..] == "mutate_round" || op[..] == "friction" {
                                    let _ = insert(pre_interv_fail, tk_h, 1);
                                }
                            }
                            if op[..] == "friction" { let _ = insert(prior_fric, tk_h, pr_fr + 1); }
                            let _ = insert(prior_sub_tot, sub_id, sub_t + 1);
                            if is_fail { let _ = insert(prior_sub_fail, sub_id, sub_f + 1); }
                            // 3-step delayed live `fix_ema` ring release!
                            let rslot = (delay_cnt % 3) as i64;
                            if delay_cnt >= 3 {
                                let dy = delay_y[rslot] as f64;
                                let dsub = delay_sub[rslot];
                                live_fix_ema = 0.70 * live_fix_ema + 0.30 * dy;
                                let prev_se = sub_fix_ema.get(dsub) ?? 0.0;
                                let _ = insert(sub_fix_ema, dsub, 0.70 * prev_se + 0.30 * dy);
                            }
                            delay_y[rslot] = oc;
                            delay_sub[rslot] = sub_id;
                            delay_cnt += 1;
                        }
                    }
                }
            }
        };
    }
    return added;
}

// Tactic 3 (`T3:MLP-CROWN`): Compact 8->8->1 continual ReLU MLP with AWD + Frobenius CROWN ball!
struct ContinualMlp8x8 {
    w1:       f32[64] = [0.0; 64],
    b1:       f32[8]  = [0.0; 8],
    w2:       f32[8]  = [0.0; 8],
    b2:       f32     = -0.20,
    anchor1:  f32[64] = [0.0; 64],
    anchor2:  f32[8]  = [0.0; 8],
}

fn mlp8_init(m: ContinualMlp8x8&, seed: u64 = 54) {
    var s = seed ^ 0x54B0000123456789;
    for i in 0..64 {
        s = (s + 0x9E3779B97F4A7C15) * 0xBF58476D1CE4E5B9;
        let u = (((s >> 40) & 0xFFFF) as f64) / 32768.0 - 1.0;
        m.w1[i] = (u * 0.25) as! f32;
        m.anchor1[i] = m.w1[i];
    }
    for h in 0..8 {
        s = (s + 0x9E3779B97F4A7C15) * 0x94D049BB133111EB;
        let u = (((s >> 40) & 0xFFFF) as f64) / 32768.0 - 1.0;
        m.b1[h] = 0.05;
        m.w2[h] = (u * 0.25) as! f32;
        m.anchor2[h] = m.w2[h];
    }
    m.b2 = -0.20;
}

fn mlp8_predict(m: const ContinualMlp8x8&, feats: const f64[8]&, fmask: u32, hid_out: f64[8]&) -> f64 {
    var acc: f64 = m.b2;
    for h in 0..8 {
        var z: f64 = m.b1[h];
        let base = h * 8;
        for d in 0..8 {
            if (fmask & ((1 as u32) << (d as u32))) != 0 {
                z += m.w1[base + d] * feats[d];
            }
        }
        let a = if z > 0.0 { z } else { 0.0 };
        hid_out[h] = a;
        acc += m.w2[h] * a;
    }
    return sigmoid_f64(acc);
}

fn mlp8_update(m: ContinualMlp8x8&, feats: const f64[8]&, y: f64, hp: const MetaHyperParams&, is_teach: bool) {
    if !is_finite(y) || !is_finite(hp.lr) { return; }
    var x2: f64 = 1.0;
    for d in 0..8 {
        if (hp.feat_mask & ((1 as u32) << (d as u32))) != 0 {
            if !is_finite(feats[d]) { return; }
            x2 += feats[d] * feats[d];
        }
    }
    if !is_finite(x2) { return; }
    var hid: f64[8] = [0.0; 8];
    let p = mlp8_predict(m, feats, hp.feat_mask, hid);
    let err = p - clamp(y, 0.0, 1.0);
    let eta = clamp(hp.lr, 0.005, 0.8) / (x2 + 1.0);
    let wb = if is_finite(hp.w_bound) { clamp(hp.w_bound, 0.5, 12.0) } else { 6.0 };
    let reg = if is_finite(hp.l2) { clamp(hp.l2, 0.0, 0.25) } else { 0.002 };
    var d1_sq: f64 = 0.0;
    var d2_sq: f64 = 0.0;
    for h in 0..8 {
        let w2_old: f64 = m.w2[h];
        let nw2 = clamp(w2_old - eta * (err * hid[h] + reg * (w2_old - m.anchor2[h])), -wb, wb);
        let d2 = nw2 - m.anchor2[h];
        d2_sq += d2 * d2;
        m.w2[h] = nw2 as! f32;
        if hid[h] > 0.0 {
            let dh = err * w2_old;
            m.b1[h] = clamp(m.b1[h] - eta * dh, -wb, wb) as! f32;
            let base = h * 8;
            for d in 0..8 {
                if (hp.feat_mask & ((1 as u32) << (d as u32))) != 0 {
                    let nw1 = clamp(m.w1[base + d] - eta * (dh * feats[d] + reg * (m.w1[base + d] - m.anchor1[base + d])), -wb, wb);
                    m.w1[base + d] = nw1 as! f32;
                }
                let d1: f64 = m.w1[base + d] - m.anchor1[base + d];
                d1_sq += d1 * d1;
            }
        } else {
            let base = h * 8;
            for d in 0..8 {
                let d1: f64 = m.w1[base + d] - m.anchor1[base + d];
                d1_sq += d1 * d1;
            }
        }
    }
    let nb2 = clamp(m.b2 - eta * err, -wb, wb);
    m.b2 = if is_finite(nb2) { nb2 as! f32 } else { 0.0 };
    let tf = if is_finite(hp.tau_f) { max(0.25, hp.tau_f) } else { 1.2 };
    let n1 = sqrt(d1_sq);
    if !is_finite(n1) {
        for i in 0..64 { m.w1[i] = m.anchor1[i]; }
    } else if n1 > tf {
        let sc = tf / n1;
        for i in 0..64 { m.w1[i] = (m.anchor1[i] + (m.w1[i] - m.anchor1[i]) * sc) as! f32; }
    }
    let n2 = sqrt(d2_sq);
    if !is_finite(n2) {
        for i in 0..8 { m.w2[i] = m.anchor2[i]; }
    } else if n2 > tf {
        let sc = tf / n2;
        for i in 0..8 { m.w2[i] = (m.anchor2[i] + (m.w2[i] - m.anchor2[i]) * sc) as! f32; }
    }
    if is_teach {
        for i in 0..64 { m.anchor1[i] = m.anchor1[i] + 0.15 * (m.w1[i] - m.anchor1[i]); }
        for i in 0..8 { m.anchor2[i] = m.anchor2[i] + 0.15 * (m.w2[i] - m.anchor2[i]); }
    }
}

// Tactic 4 (`T4:SepCma-TRM`): 4-unit contractive recursive TRM (`h_{k+1} = 0.5*h_k + 0.5*tanh(W_rec*h_k + W_in*x)`)
// tuned gradient-free by `gfork_opt::SepCmaEs` + `gfork_opt::DroHedge` over rolling chronological slices!
struct TrmUnit4 {
    theta: f64[16] = [0.0; 16], // [w_in[8], w_rec[4], w_out[3], bias]
}

pure fn trm4_predict(theta: const f64[:], feats: const f64[8]&, fmask: u32) -> f64 {
    var drive: f64 = 0.0;
    for d in 0..8 {
        if (fmask & ((1 as u32) << (d as u32))) != 0 {
            drive += (theta[d] - 0.5) * 2.0 * feats[d];
        }
    }
    var h0: f64 = 0.0; var h1: f64 = 0.0; var h2: f64 = 0.0;
    let r0 = clamp((theta[8] - 0.5) * 1.4, -0.7, 0.7);
    let r1 = clamp((theta[9] - 0.5) * 1.4, -0.7, 0.7);
    let r2 = clamp((theta[10] - 0.5) * 1.4, -0.7, 0.7);
    let r3 = clamp((theta[11] - 0.5) * 1.4, -0.7, 0.7);
    // 4 contractive Banach steps (Lipschitz < 0.85 guaranteed!).
    for _ in 0..4 {
        let n0 = 0.5 * h0 + 0.5 * tanh(drive + r0 * h0 + 0.25 * r1 * h1);
        let n1 = 0.5 * h1 + 0.5 * tanh(0.7 * drive + r2 * h1 + 0.25 * r3 * h2);
        let n2 = 0.5 * h2 + 0.5 * tanh(0.4 * drive + r1 * h2 - 0.25 * r0 * h0);
        h0 = n0; h1 = n1; h2 = n2;
    }
    let logit = (theta[12] - 0.5) * 3.0 * h0 + (theta[13] - 0.5) * 3.0 * h1 +
                (theta[14] - 0.5) * 3.0 * h2 + (theta[15] - 0.5) * 3.0;
    return sigmoid_f64(logit);
}

// Tactic 5 (`T5:Sym-LGG`): Pure discrete symbolic `E-Stitch` LGG rule learner (`0` continuous weights, 64 B table!).
// Bitwise anti-unification (`mask & parent_mask`) generalizes sparse conjunctive rules to broader LGG templates.
struct SymbolicLgg64 {
    pos: u16[64] = [0; 64],
    tot: u16[64] = [0; 64],
}

pure fn sym_lgg_key(feats: const f64[8]&, fmask: u32) -> i64 {
    var k: i64 = 0;
    if (fmask & 1) != 0 && feats[0] >= 0.45 { k = k | 1; }   // high bpl
    if (fmask & 4) != 0 && feats[2] >= 0.25 { k = k | 2; }   // prior churn
    if (fmask & 8) != 0 && feats[3] >= 0.50 { k = k | 4; }   // has_cpp
    if (fmask & 16) != 0 && feats[4] >= 0.50 { k = k | 8; }  // has_sec
    if (fmask & 32) != 0 && (feats[5] >= 0.50 || feats[6] >= 0.50) { k = k | 16; } // tla/gpu
    if (fmask & 128) != 0 && feats[7] >= 0.20 { k = k | 32; } // prior_fail
    return k;
}

pure fn sym_lgg_predict(m: const SymbolicLgg64&, key: i64) -> f64 {
    let k = clamp(key, 0, 63);
    if m.tot[k] >= 4 {
        return (m.pos[k] + 1.0) / (m.tot[k] + 2.0);
    }
    // LGG anti-unification fallback: pool matching generalized sub-patterns (bit-subset lattice!).
    var p_sum: f64 = 0.0;
    var t_sum: f64 = 0.0;
    for b in 0..64 {
        if (b & k) == b && m.tot[b] > 0 {
            p_sum += m.pos[b];
            t_sum += m.tot[b];
        }
    }
    if t_sum >= 2.0 { return (p_sum + 1.0) / (t_sum + 2.0); }
    // Global Laplace prior across all observed rules.
    var gp: f64 = 0.0; var gt: f64 = 0.0;
    for b in 0..64 { gp += m.pos[b]; gt += m.tot[b]; }
    return (gp + 1.0) / (gt + 2.0);
}

fn sym_lgg_update(m: SymbolicLgg64&, key: i64, y: i32) {
    let k = clamp(key, 0, 63);
    if m.tot[k] < 65000 {
        m.tot[k] += 1;
        if y != 0 { m.pos[k] += 1; }
    }
}

fn apply_tactic_update(r: const EpisodeRow&, tactic_id: i32, hp: const MetaHyperParams&,
                       cw: ConsultantWeights&, rff: gfork_opt::RffSurrogate&,
                       mlp: ContinualMlp8x8&, lgg: SymbolicLgg64&, masked_x: f64[8]&) {
    let y = r.label as f64;
    if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO {
        ensemble_update3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, y, hp, r.is_teach, r.ips_w);
    } else if tactic_id == gfork_opt::META_TACTIC_RFF_GP_MDL {
        for d in 0..8 {
            masked_x[d] = if (hp.feat_mask & ((1 as u32) << (d as u32))) != 0 { r.feats[d] } else { 0.0 };
        }
        gfork_opt::rff_update(rff, masked_x[..], y);
    } else if tactic_id == gfork_opt::META_TACTIC_MLP_CROWN {
        mlp8_update(mlp, r.feats, y, hp, r.is_teach);
    } else if tactic_id == gfork_opt::META_TACTIC_SYMBOLIC_LGG {
        sym_lgg_update(lgg, sym_lgg_key(r.feats, hp.feat_mask), r.label);
    }
}

// Strictly chronological prequential blind-OOD evaluation of a single tactic (`1..5`) over `rows`!
// Warms up causally on `0..eval_start`, accumulates ALL blind-OOD metrics strictly on `eval_start..n`,
// delays `source == 2` (`git_commit` `Y_fix3`) updates by 3 steps (0 lookahead leakage!), and scores against
// causal running base-rate `p_base(t) = (pos_{<t} + 1) / (t + 2)` via exact `MagSaviW` (`max_diff=13.3`) + MDL!
fn sdlc_meta_eval_tactic(rows: const EpisodeRow[:], tactic_id: i32, hp: const MetaHyperParams&,
                         out_m: TacticMetrics&, out_cw: ConsultantWeights&, write_cw: bool,
                         eval_start: i64 = 0) {
    out_m = TacticMetrics { tactic_id: tactic_id };
    let n = rows.len;
    if n <= 0 { return; }
    let es_idx = clamp(eval_start, 0, n - 1);
    let n_eval = n - es_idx;

    var cw = ConsultantWeights {};
    cw.crown.tau_f = hp.tau_f as! f32;
    cw.layer_m.hp = hp;
    cw.layer_m.active_tactic = tactic_id;

    var rff = gfork_opt::RffSurrogate {};
    if tactic_id == gfork_opt::META_TACTIC_RFF_GP_MDL {
        gfork_opt::rff_init(rff, 8, 24, clamp(hp.tau_f, 0.3, 4.0), clamp(0.03 + hp.l2 * 20.0, 0.02, 0.8), 54);
    }
    var mlp = ContinualMlp8x8 {};
    if tactic_id == gfork_opt::META_TACTIC_MLP_CROWN { mlp8_init(mlp, 54); }

    var trm = TrmUnit4 {};
    var es_trm = gfork_opt::SepCmaEs {};
    var dro_trm = gfork_opt::DroHedge {};
    if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM {
        for j in 0..16 { trm.theta[j] = 0.5; }
        gfork_opt::cma_init(es_trm, 16, 6, 0.22, 54);
        dro_trm = gfork_opt::dro_hedge_init(2, 0.65, 0.35);
    }
    var lgg = SymbolicLgg64 {};

    var preds: f64[>..] = [];
    var fpreds: f64[>..] = [];
    var labels: i32[>..] = [];
    preds.resize(n_eval, 0.5);
    fpreds.resize(n_eval, 0.5);
    labels.resize(n_eval, 0);
    var anchor_captured = false;

    // Compact parameter byte footprints + BIC/MDL complexity penalty `(k/2)*log2(n_eval)` bits.
    var mbytes: i64 = 96;
    var k_params: f64 = 14.0;
    if tactic_id == gfork_opt::META_TACTIC_RFF_GP_MDL { mbytes = 24 * 8; k_params = 24.0; }
    else if tactic_id == gfork_opt::META_TACTIC_MLP_CROWN { mbytes = 324; k_params = 81.0; }
    else if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM { mbytes = 128; k_params = 16.0; }
    else if tactic_id == gfork_opt::META_TACTIC_SYMBOLIC_LGG { mbytes = 64; k_params = 12.0; }
    let comp_bits = 0.5 * k_params * (log(max(2.0, n_eval as f64)) / 0.6931471805599453);

    var ms = gfork_opt::mag_savi_init(0.05);
    var brier_sum: f64 = 0.0;
    var ll_cand_sum: f64 = 0.0;
    var ll_base_sum: f64 = 0.0;
    var pos_causal: i64 = 0; // strictly revealed causal positive count (`git` labels delayed by 3 steps!)
    var n_causal: i64 = 0;
    var pos_eval: i64 = 0;
    var beat_streak: i64 = 0;
    var max_beat_streak: i64 = 0;
    var masked_x: f64[8] = [0.0; 8];
    var hid_s: f64[8] = [0.0; 8];
    var xs_buf: f64[>..] = [];
    var zs_buf: f64[>..] = [];
    var ys_buf: f64[>..] = [];
    if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM {
        xs_buf.resize(6 * 16, 0.0);
        zs_buf.resize(6 * 16, 0.0);
        ys_buf.resize(6, 0.0);
    }

    // Track up to 16 chronological holdout blocks for real block-by-block `VilleFrustrationStop` switching!
    let n_blk = clamp(n_eval / 16, 1, 16);
    var blk_br: f64[16] = [0.0; 16];
    var blk_cnt: i64[16] = [0; 16];
    var blk_mdl: f64[16] = [0.0; 16];

    var frozen_w: f32[8] = [0.0; 8];
    var frozen_bias: f32 = 0.0;
    for i in 0..n {
        if i == es_idx && es_idx > 0 && !anchor_captured && tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO {
            for d in 0..8 {
                cw.crown.anchor_w[d] = cw.crown.w[d];
                frozen_w[d] = cw.crown.w[d];
            }
            cw.crown.anchor_bias = cw.crown.bias;
            frozen_bias = cw.crown.bias;
            anchor_captured = true;
        }
        let r = rows[i];
        for d in 0..8 {
            masked_x[d] = if (hp.feat_mask & ((1 as u32) << (d as u32))) != 0 { r.feats[d] } else { 0.0 };
        }
        // 1. PRE prediction strictly BEFORE observing `r.label` (and before releasing `rows[i-3]` whose `Y_fix3` depends on `i`!)
        var p: f64 = 0.5;
        var pc_i: f64 = 0.5;
        var pf_i: f64 = 0.5;
        if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO {
            let pk, pc, pm = ensemble_predict3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, hp.feat_mask);
            pc_i = pc;
            pf_i = if anchor_captured {
                silicon_crown_predict_raw(frozen_w, frozen_bias, r.feats, hp.feat_mask)
            } else {
                silicon_crown_predict_anchor(cw.crown, r.feats, hp.feat_mask)
            };
            let pc_eff = if anchor_captured { mixview_predict(cw, pc, pf_i) } else { pc };
            p = (pk + pc_eff + pm) / 3.0;
        } else if tactic_id == gfork_opt::META_TACTIC_RFF_GP_MDL {
            if n_causal < 4 { p = (pos_causal + 1.0) / (n_causal + 2.0); }
            else {
                let mu, vr = gfork_opt::rff_predict(rff, masked_x[..]);
                let shrink = 1.0 / sqrt(1.0 + 0.5 * max(0.0, vr));
                p = clamp(0.5 + (mu - 0.5) * shrink, 0.02, 0.98);
            }
        } else if tactic_id == gfork_opt::META_TACTIC_MLP_CROWN {
            p = mlp8_predict(mlp, r.feats, hp.feat_mask, hid_s);
        } else if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM {
            p = trm4_predict(trm.theta[..], r.feats, hp.feat_mask);
        } else {
            p = sym_lgg_predict(lgg, sym_lgg_key(r.feats, hp.feat_mask));
        }

        if i >= es_idx {
            let ei = i - es_idx;
            let y = r.label as f64;
            let p_base = (pos_causal + 1.0) / (n_causal + 2.0);
            preds[ei] = p;
            fpreds[ei] = pf_i;
            labels[ei] = r.label;
            let br = (p - y) * (p - y);
            brier_sum += br;
            let lc = bce_bits(p, y);
            let lb = bce_bits(p_base, y);
            ll_cand_sum += lc;
            ll_base_sum += lb;
            let _ = gfork_opt::mag_savi_update(ms, lc, lb, BCE_MAX_DIFF_BITS);
            if lc < lb {
                beat_streak += 1;
                if beat_streak > max_beat_streak { max_beat_streak = beat_streak; }
            } else {
                beat_streak = 0;
            }
            if r.label != 0 { pos_eval += 1; }
            let bi = clamp((ei * n_blk) / n_eval, 0, n_blk - 1);
            blk_br[bi] += br;
            blk_cnt[bi] += 1;
            let prog_comp = comp_bits * ((ei + 1.0) / n_eval);
            blk_mdl[bi] = (ll_base_sum - ll_cand_sum) - prog_comp;
        }

        // 2. Online update strictly AFTER scoring step `i`:
        //    release `rows[i - 3]` (`git_commit` `Y_fix3`, whose window ends at `i`) strictly AFTER predicting `i`!
        if i >= 3 && rows[i - 3].source == 2 {
            let rd = rows[i - 3];
            n_causal += 1;
            if rd.label != 0 { pos_causal += 1; }
            if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO && anchor_captured && (i - 3) >= es_idx {
                let pc_d = silicon_crown_predict_masked(cw.crown, rd.feats, hp.feat_mask);
                let pf_d = silicon_crown_predict_raw(frozen_w, frozen_bias, rd.feats, hp.feat_mask);
                mixview_hedge_update(cw.layer_m, pc_d, pf_d, rd.label);
            }
            apply_tactic_update(rd, tactic_id, hp, cw, rff, mlp, lgg, masked_x);
        }
        if r.source != 2 {
            n_causal += 1;
            if r.label != 0 { pos_causal += 1; }
            if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO && anchor_captured && i >= es_idx {
                mixview_hedge_update(cw.layer_m, pc_i, pf_i, r.label);
            }
            apply_tactic_update(r, tactic_id, hp, cw, rff, mlp, lgg, masked_x);
        }
        if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM && ((i + 1) % 16) == 0 && i >= 19 {
            // Restrict window strictly to already-revealed causal labels (`<= i - 3` for git safety!).
            let rev_end = i - 3;
            let win_s = max(0, rev_end - 63);
            let mid = (win_s + rev_end + 1) / 2;
            es_trm.best_y = 1e30;
            if es_trm.sigma < 0.08 { es_trm.sigma = 0.08; }
            for _ in 0..3 {
                gfork_opt::cma_ask(es_trm, xs_buf[..], zs_buf[..]);
                var best_k: i64 = 0;
                var best_sl: f64[2] = [1e30, 1e30];
                for c in 0..6 {
                    let th = xs_buf[(c * 16)..((c + 1) * 16)];
                    var l0: f64 = 0.0; var n0: i64 = 0;
                    var l1: f64 = 0.0; var n1: i64 = 0;
                    for j in win_s..(rev_end + 1) {
                        let pj = trm4_predict(th, rows[j].feats, hp.feat_mask);
                        let b = bce_bits(pj, rows[j].label);
                        if j < mid { l0 += b; n0 += 1; } else { l1 += b; n1 += 1; }
                    }
                    let s0 = l0 / max(1, n0);
                    let s1 = l1 / max(1, n1);
                    let yv = dro_trm.weights[0] * s0 + dro_trm.weights[1] * s1;
                    ys_buf[c] = yv;
                    if c == 0 || yv < ys_buf[best_k] {
                        best_k = c;
                        best_sl[0] = s0; best_sl[1] = s1;
                    }
                }
                let _ = gfork_opt::dro_hedge_step(dro_trm, best_sl[..]);
                gfork_opt::cma_tell_antithetic_flat(es_trm, xs_buf[..], zs_buf[..], ys_buf[..], 0.30);
            }
            for d in 0..16 { trm.theta[d] = es_trm.mean[d]; }
        }
    }

    // Flush the last <=3 delayed git updates into final persisted `cw` AFTER holdout scoring is complete.
    if write_cw && tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO {
        let flush_s = max(0, n - 3);
        for fi in flush_s..n {
            if rows[fi].source == 2 {
                apply_tactic_update(rows[fi], tactic_id, hp, cw, rff, mlp, lgg, masked_x);
            }
        }
    }

    // Dedicated adaptive micro-timing pass (>= 2 ms window -> eliminates Windows clock quantization!).
    let bench_n = min(n, 64);
    var bench_calls: i64 = 0;
    var lat_sink: f64 = 0.0;
    let t_b0 = time_ns();
    var t_b_ns: i64 = 0;
    for rep in 0..4096 {
        for j in 0..bench_n {
            let idx = n - bench_n + ((j + rep) % bench_n);
            let r = rows[idx];
            if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO {
                let pk, pc, pm = ensemble_predict3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, hp.feat_mask);
                lat_sink += (pk + pc + pm) / 3.0;
            } else if tactic_id == gfork_opt::META_TACTIC_RFF_GP_MDL {
                for d in 0..8 {
                    masked_x[d] = if (hp.feat_mask & ((1 as u32) << (d as u32))) != 0 { r.feats[d] } else { 0.0 };
                }
                let mu, _ = gfork_opt::rff_predict(rff, masked_x[..]);
                lat_sink += mu;
            } else if tactic_id == gfork_opt::META_TACTIC_MLP_CROWN {
                lat_sink += mlp8_predict(mlp, r.feats, hp.feat_mask, hid_s);
            } else if tactic_id == gfork_opt::META_TACTIC_SEPCMA_TRM {
                lat_sink += trm4_predict(trm.theta[..], r.feats, hp.feat_mask);
            } else {
                lat_sink += sym_lgg_predict(lgg, sym_lgg_key(r.feats, hp.feat_mask));
            }
        }
        bench_calls += bench_n;
        if (rep & 15) == 15 {
            t_b_ns = time_ns() - t_b0;
            if t_b_ns >= 2000000 { break; }
        }
    }
    if t_b_ns <= 0 { t_b_ns = max(1, time_ns() - t_b0); }

    let raw_gain = ll_base_sum - ll_cand_sum;
    let net_gain = raw_gain - comp_bits;

    out_m.n_eval = n_eval;
    out_m.n_pos = pos_eval;
    out_m.auroc = compute_auroc(preds[..], labels[..]);
    out_m.brier = brier_sum / n_eval;
    out_m.ece = compute_ece(preds[..], labels[..]);
    out_m.max_group_ece = compute_max_group_ece(preds[..], labels[..], rows, es_idx, 8);
    out_m.mag_savi_w = gfork_opt::mag_savi_wealth(ms);
    out_m.raw_mdl_gain_bits = raw_gain;
    out_m.model_bytes = mbytes;
    out_m.complexity_bits = comp_bits;
    out_m.net_mdl_gain_bits = net_gain;
    out_m.avg_lat_us = (t_b_ns / 1000.0) / max(1, bench_calls);
    if lat_sink < -1e29 { out_m.avg_lat_us = -1.0; } // real DCE barrier AFTER final write!
    out_m.action = sdlc_eval_harness_action(n_eval, net_gain, out_m.mag_savi_w, net_gain, max_beat_streak);
    out_m.pruned_by_ratchet = net_gain <= 0.0;
    out_m.n_blocks = n_blk;
    for b in 0..n_blk {
        out_m.block_brier[b] = if blk_cnt[b] > 0 { blk_br[b] / blk_cnt[b] } else { out_m.brier };
        out_m.block_mdl[b] = blk_mdl[b];
    }

    if write_cw {
        cw.layer_m.ood_n = n_eval;
        cw.layer_m.ood_pos = pos_eval;
        cw.layer_m.ood_auroc = out_m.auroc;
        cw.layer_m.ood_brier = out_m.brier;
        cw.layer_m.ood_ece = out_m.ece;
        cw.layer_m.ood_max_group_ece = out_m.max_group_ece;
        cw.layer_m.ood_mag_savi = out_m.mag_savi_w;
        cw.layer_m.ood_mdl_gain = out_m.net_mdl_gain_bits;
        cw.layer_m.ood_cal_ok = sdlc_meta_cal_ok(n_eval, out_m.ece, out_m.max_group_ece, out_m.auroc);
        if tactic_id == gfork_opt::META_TACTIC_LINEAR_LOO && anchor_captured {
            // Keep persisted `anchor_w`/`anchor_bias` strictly immutable to the exact pre-holdout `frozen_w`
            // measured by `frozen_auroc` (never mutated by holdout `is_teach` updates!).
            for d in 0..8 { cw.crown.anchor_w[d] = frozen_w[d]; }
            cw.crown.anchor_bias = frozen_bias;
            cw.layer_m.frozen_schema_ver = META_FEAT_SCHEMA_VER;
            cw.layer_m.frozen_auroc = compute_auroc(fpreds[..], labels[..]);
        }
        out_cw = cw;
    }
}

// Decodes a normalized `[0, 1]^6` MF-MOBO/SepCmaEs vector into concrete `MetaHyperParams`.
pure fn decode_hp_vec(x: const f64[:], feat_mask: u32, hp_rev: i32) -> MetaHyperParams {
    let lr = 0.02 + clamp(x[0], 0.0, 1.0) * 0.63;               // [0.02, 0.65]
    let l2 = clamp(x[1], 0.0, 1.0) * 0.05;                       // [0.00, 0.05]
    let wb = 0.8 + clamp(x[2], 0.0, 1.0) * 7.2;                  // [0.8, 8.0]
    let tf = 0.35 + clamp(x[3], 0.0, 1.0) * 2.65;                // [0.35, 3.00]
    let va = 0.02 + clamp(x[4], 0.0, 1.0) * 0.13;                // [0.02, 0.15]
    let ms = 6 + ((clamp(x[5], 0.0, 1.0) * 14.0) as i64);        // [6, 20]
    return MetaHyperParams {
        lr: lr, l2: l2, w_bound: wb, tau_f: tf, feat_mask: feat_mask,
        ville_alpha: va, ville_min_stalls: ms, hp_rev: hp_rev,
    };
}

// Computes 4-slice chronological OOD Brier losses for `MetaMoboTuner` DRO-Hedge robustness
// (with strict 3-step delay on `source == 2` git `Y_fix3` updates!).
fn eval_hp_4slices(rows: const EpisodeRow[:], hp: const MetaHyperParams&,
                   out_slices: f64[4]&, out_auroc: f64&, out_brier: f64&) {
    let n = rows.len;
    for s in 0..4 { out_slices[s] = 0.25; }
    out_auroc = 0.5;
    out_brier = 0.25;
    if n < 8 { return; }
    var cw = ConsultantWeights {};
    cw.crown.tau_f = hp.tau_f as! f32;
    var preds: f64[>..] = [];
    var labels: i32[>..] = [];
    preds.resize(n, 0.5);
    labels.resize(n, 0);
    var sl_sum: f64[4] = [0.0; 4];
    var sl_cnt: i64[4] = [0; 4];
    var tot_br: f64 = 0.0;
    for i in 0..n {
        let r = rows[i];
        let pk, pc, pm = ensemble_predict3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, hp.feat_mask);
        let p = (pk + pc + pm) / 3.0;
        let y = r.label as f64;
        let br = (p - y) * (p - y);
        preds[i] = p;
        labels[i] = r.label;
        tot_br += br;
        let si = clamp((i * 4) / n, 0, 3);
        sl_sum[si] += br;
        sl_cnt[si] += 1;
        if i >= 3 && rows[i - 3].source == 2 {
            let rd = rows[i - 3];
            ensemble_update3(cw, rd.bpl, rd.cnb, rd.churn, rd.feats, rd.mi, rd.gden, rd.label, hp, rd.is_teach, rd.ips_w);
        }
        if r.source != 2 {
            ensemble_update3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, y, hp, r.is_teach, r.ips_w);
        }
    }
    for s in 0..4 {
        out_slices[s] = if sl_cnt[s] > 0 { sl_sum[s] / sl_cnt[s] } else { 0.25 };
    }
    out_brier = tot_br / n;
    out_auroc = compute_auroc(preds[..], labels[..]);
}

// `gmem sdlc tune [--git-log <tsv>]`: executes the full `54B-META-TUNER` strictly chronological blind-OOD experiment loop:
//   1. Loads deduplicated live episodes + optional chronological git-history fixup/Y_fix3 commits.
//   2. Splits chronologically `60% tune / 40% unseen blind holdout` (`eval_start = split` when `n >= 20`, 0 selection leakage!).
//   3. Runs LOO feature pruning + `MetaMoboTuner` (MF-MOBO + SepCmaEs + DroHedge) strictly on the tune prefix `rows[0..split]`.
//   4. Evaluates all 5 tactics on the unseen chronological holdout tail `rows[split..n]` + runs block-wise `MetaVilleSwitch`!
//   5. Persists winning weights, tuned hyperparameters (`hp_rev += 1`), active tactic, and served-model OOD calibration health!
fn sdlc_meta_tune_report(root_dir: const u8[:], git_tsv_path: const u8[:], as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var prev_cw = ConsultantWeights {};
    let _ = sdlc_meta_load_weights(root_dir, prev_cw);
    let next_rev = prev_cw.layer_m.hp.hp_rev + 1;

    var rows: EpisodeRow[>..] = [];
    let n_git = sdlc_meta_load_git_episodes(git_tsv_path, 0, rows);
    var n_dedup: i64 = 0;
    var n_charter_t: i64 = 0;
    var unused_t: i64 = 0;
    let n_live = sdlc_meta_load_live_episodes(root_dir, rows, n_dedup, n_charter_t, unused_t);
    if rows.len < 4 {
        if as_json { format(out, "{\"ok\":false,\"err\":\"insufficient episodes (<4)\",\"n\":", rows.len, "}\n"); }
        else { format(out, "gmem sdlc tune: insufficient episodes (n=", rows.len, ")\n"); }
        return 1;
    }

    // Strict chronological embargo split (with 3-row git `Y_fix3` embargo so tune prefix never peeks holdout!):
    let eval_start = if rows.len >= 20 { (rows.len * 60) / 100 } else { 0 };
    let tune_end = if eval_start >= 11 && rows[eval_start - 1].source == 2 { eval_start - 3 }
                   else if eval_start >= 8 { eval_start }
                   else { rows.len };

    // Step A: LOO Feature Pruning strictly on chronological tune prefix `rows[0..tune_end]`.
    let base_hp = MetaHyperParams {};
    var base_sl: f64[4] = [0.0; 4];
    var base_auc: f64 = 0.5;
    var base_br: f64 = 0.25;
    eval_hp_4slices(rows[0..tune_end], base_hp, base_sl, base_auc, base_br);
    var best_mask: u32 = 0xFF;
    var cur_br = base_br;
    for fi in 0..8 {
        let cand_m = best_mask & ~((1 as u32) << (fi as u32));
        if cand_m == 0 { continue; }
        var chp = base_hp;
        chp.feat_mask = cand_m;
        var csl: f64[4] = [0.0; 4];
        var cauc: f64 = 0.5;
        var cbr: f64 = 0.25;
        eval_hp_4slices(rows[0..tune_end], chp, csl, cauc, cbr);
        if cbr + 1e-4 < cur_br && cauc + 0.005 >= base_auc {
            best_mask = cand_m;
            cur_br = cbr;
        }
    }

    // Step B: Outer-loop `MetaMoboTuner` (MF-MOBO + SepCmaEs + DroHedge, 5 gens x 6 pop = 30 prefix evals!).
    var mt = gfork_opt::MetaMoboTuner {};
    var es_hp = gfork_opt::SepCmaEs {};
    gfork_opt::meta_mobo_init(mt, es_hp, 6, 4, 6, 0.85, 54);
    var xs: f64[>..] = []; xs.resize(6 * 6, 0.0);
    var zs: f64[>..] = []; zs.resize(6 * 6, 0.0);
    var s_losses: f64[>..] = []; s_losses.resize(6 * 4, 0.0);
    var c_norm: f64[>..] = []; c_norm.resize(6, 0.0);
    var best_hp = MetaHyperParams { feat_mask: best_mask, hp_rev: next_rev };
    let base_cost = clamp((best_hp.w_bound / 16.0) + (best_hp.tau_f / 6.0) * 0.5, 0.0, 1.0);
    let base_dro = gfork_opt::mf_mobo_score(mt.mobo, cur_br, base_cost);
    for _ in 0..5 {
        gfork_opt::meta_mobo_ask(es_hp, xs[..], zs[..]);
        for c in 0..6 {
            let chp = decode_hp_vec(xs[(c * 6)..((c + 1) * 6)], best_mask, next_rev);
            var csl: f64[4] = [0.0; 4];
            var cauc: f64 = 0.5;
            var cbr: f64 = 0.25;
            eval_hp_4slices(rows[0..tune_end], chp, csl, cauc, cbr);
            for s in 0..4 { s_losses[c * 4 + s] = csl[s]; }
            c_norm[c] = clamp((chp.w_bound / 16.0) + (chp.tau_f / 6.0) * 0.5, 0.0, 1.0);
        }
        let _ = gfork_opt::meta_mobo_tell(mt, es_hp, xs[..], zs[..], s_losses[..], c_norm[..]);
    }
    if mt.evals > 0 && mt.best_y < base_dro {
        best_hp = decode_hp_vec(mt.best_x[0..6], best_mask, next_rev);
    }

    // Step C: Fail-Closed Holdout Brier Gate (`54A-META-PERFORMATIVE-MULTICAL-DTACI`):
    // Evaluate baseline/previous `ref_hp` vs tuned `best_hp` strictly on unseen holdout `rows[eval_start..n]`.
    // Reject tuned `best_hp` whenever it regresses holdout Brier or breaches `max_group_ece <= 0.18`!
    let ref_hp = if prev_cw.updates > 0 { prev_cw.layer_m.hp } else { base_hp };
    var ref_m = TacticMetrics {};
    var ref_cw = ConsultantWeights {};
    sdlc_meta_eval_tactic(rows[..], gfork_opt::META_TACTIC_LINEAR_LOO, ref_hp, ref_m, ref_cw, true, eval_start);
    var cand_m = TacticMetrics {};
    var cand_cw = ConsultantWeights {};
    sdlc_meta_eval_tactic(rows[..], gfork_opt::META_TACTIC_LINEAR_LOO, best_hp, cand_m, cand_cw, true, eval_start);
    let holdout_accepted = sdlc_meta_holdout_accept(ref_m.brier, ref_m.max_group_ece,
                                                    cand_m.brier, cand_m.max_group_ece);
    let eff_hp = if holdout_accepted { best_hp } else { ref_hp };

    let regime_h = fnv1a_64("gfork-54b") ^ ((rows.len as u64) / 64);
    var sw = gfork_opt::MetaVilleSwitch {};
    var tabu = gfork_opt::TabuSet {};
    gfork_opt::meta_switch_init(sw, tabu, eff_hp.ville_alpha, eff_hp.ville_min_stalls, regime_h);

    var tms: TacticMetrics[5] = [TacticMetrics {}; 5];
    var final_cw = if holdout_accepted { cand_cw } else { ref_cw };
    var dummy_cw = ConsultantWeights {};
    for ti in 0..5 {
        let tid = (ti + 1) as! i32;
        if tid == gfork_opt::META_TACTIC_LINEAR_LOO {
            tms[ti] = if holdout_accepted { cand_m } else { ref_m };
        } else {
            sdlc_meta_eval_tactic(rows[..], tid, eff_hp, tms[ti], dummy_cw, false, eval_start);
        }
        // Feed real chronological holdout block stream into `MetaVilleSwitch` (`VilleFrustrationStop` + Ratchet)!
        let prev_active = sw.active;
        let nb = max(1, tms[ti].n_blocks);
        var switched_any = false;
        for b in 0..nb {
            let _, swd = gfork_opt::meta_switch_observe(sw, tabu, tid, tms[ti].block_brier[b],
                                                        tms[ti].block_mdl[b], tms[ti].mag_savi_w,
                                                        tms[ti].model_bytes, tms[ti].avg_lat_us);
            if swd { switched_any = true; }
        }
        // Ensure final holdout net-MDL ratchet check runs even when `nb < min_stalls`.
        while sw.slots[ti].evals < sw.min_stalls {
            let _, swd = gfork_opt::meta_switch_observe(sw, tabu, tid, tms[ti].brier,
                                                        tms[ti].net_mdl_gain_bits, tms[ti].mag_savi_w,
                                                        tms[ti].model_bytes, tms[ti].avg_lat_us);
            if swd { switched_any = true; }
        }
        // Final holdout reconciliation: never keep a tactic pruned solely from a transient early block
        // when its full blind holdout earns positive net MDL without tripping Ville frustration!
        sw.slots[ti].mdl_gain = tms[ti].net_mdl_gain_bits;
        if tms[ti].net_mdl_gain_bits > 0.0 && sw.slots[ti].e_val < sw.threshold {
            sw.slots[ti].dropped = false;
        }
        if switched_any || (prev_active == tid && sw.active != tid) { tms[ti].switched_out = true; }
        if sw.slots[ti].dropped { tms[ti].pruned_by_ratchet = true; }
    }

    let win_tid = gfork_opt::meta_switch_best_tactic(sw);
    let win_m = tms[clamp(win_tid - 1, 0, 4)];
    let served_m = tms[0]; // Live `gmem wake`/`claim`/`ask` serves the T1 linear ensemble -> persist honest T1 cal!
    final_cw.crown.teach_count += n_charter_t as! i32;
    final_cw.layer_m.hp = eff_hp;
    final_cw.layer_m.active_tactic = win_tid;
    final_cw.layer_m.tactic_switches = sw.switches;
    final_cw.layer_m.tactic_pruned_mask = gfork_opt::meta_switch_pruned_mask(sw);
    final_cw.layer_m.ood_n = served_m.n_eval;
    final_cw.layer_m.ood_pos = served_m.n_pos;
    final_cw.layer_m.ood_auroc = served_m.auroc;
    final_cw.layer_m.ood_brier = served_m.brier;
    final_cw.layer_m.ood_ece = served_m.ece;
    final_cw.layer_m.ood_max_group_ece = served_m.max_group_ece;
    final_cw.layer_m.ood_mag_savi = served_m.mag_savi_w;
    final_cw.layer_m.ood_mdl_gain = win_m.net_mdl_gain_bits;
    final_cw.layer_m.ood_cal_ok = sdlc_meta_cal_ok(served_m.n_eval, served_m.ece,
                                                   served_m.max_group_ece, served_m.auroc);
    final_cw.layer_m.merges_since_tune = 0;
    for s in 0..6 { final_cw.layer_m.t0_p[s] = prev_cw.layer_m.t0_p[s]; }
    let _ = sdlc_meta_save_weights(root_dir, final_cw);

    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"tune\",\"n_total\":", rows.len,
               ",\"n_tune\":", tune_end, ",\"n_holdout\":", win_m.n_eval,
               ",\"n_live\":", n_live, ",\"n_git\":", n_git, ",\"n_pos\":", win_m.n_pos,
               ",\"deduped_post\":", n_dedup, ",\"c_teach\":", final_cw.crown.teach_count,
               ",\"holdout_gate\":\"", if holdout_accepted { "ACCEPTED" } else { "REJECTED" },
               "\",\"hp_rev\":", eff_hp.hp_rev, ",\"active_tactic\":", win_tid,
               ",\"active_tactic_name\":\"", gfork_opt::meta_tactic_name(win_tid),
               "\",\"switches\":", sw.switches, ",\"pruned_mask\":", final_cw.layer_m.tactic_pruned_mask,
               ",\"best_hp\":{\"lr\":");
        json::format_number(out, eff_hp.lr);
        out.append(",\"l2\":"); json::format_number(out, eff_hp.l2);
        out.append(",\"w_bound\":"); json::format_number(out, eff_hp.w_bound);
        out.append(",\"tau_f\":"); json::format_number(out, eff_hp.tau_f);
        format(out, ",\"feat_mask\":", eff_hp.feat_mask, ",\"ville_alpha\":");
        json::format_number(out, eff_hp.ville_alpha);
        format(out, ",\"ville_min_stalls\":", eff_hp.ville_min_stalls, "},\"tactics\":[");
        for ti in 0..5 {
            if ti > 0 { out.push(','); }
            let m = tms[ti];
            format(out, "{\"id\":", m.tactic_id, ",\"name\":\"", gfork_opt::meta_tactic_name(m.tactic_id),
                   "\",\"auroc\":");
            json::format_number(out, m.auroc);
            out.append(",\"brier\":"); json::format_number(out, m.brier);
            out.append(",\"ece\":"); json::format_number(out, m.ece);
            out.append(",\"max_group_ece\":"); json::format_number(out, m.max_group_ece);
            out.append(",\"mag_savi\":"); json::format_number(out, m.mag_savi_w);
            out.append(",\"raw_mdl_bits\":"); json::format_number(out, m.raw_mdl_gain_bits);
            out.append(",\"net_mdl_bits\":"); json::format_number(out, m.net_mdl_gain_bits);
            out.append(",\"lat_us\":"); json::format_number(out, m.avg_lat_us);
            format(out, ",\"bytes\":", m.model_bytes,
                   ",\"switched\":", if m.switched_out { "true" } else { "false" },
                   ",\"pruned\":", if m.pruned_by_ratchet { "true" } else { "false" },
                   ",\"action\":\"", harness_action_name(m.action), "\"}");
        }
        out.append("]}\n");
    } else {
        format(out, "gmem sdlc tune (54B-META-TUNER strict blind-OOD holdout=", win_m.n_eval, "/", rows.len,
               " [tune=", tune_end, ", live=", n_live, ", git=", n_git, ", holdout_pos=", win_m.n_pos,
               ", dedup=", n_dedup, ", teach=", final_cw.crown.teach_count,
               ", holdout_gate=", if holdout_accepted { "ACCEPTED" } else { "REJECTED" }, "])\n",
               "  eff_hp(r", eff_hp.hp_rev, "): lr=", eff_hp.lr, " l2=", eff_hp.l2,
               " w_bound=", eff_hp.w_bound, " tau_f=", eff_hp.tau_f,
               " feat_mask=", eff_hp.feat_mask, " ville_stalls=", eff_hp.ville_min_stalls, "\n",
               "  winner: ", gfork_opt::meta_tactic_name(win_tid),
               " (switches=", sw.switches, ", pruned_mask=", final_cw.layer_m.tactic_pruned_mask,
               ", max_grp_ece=", served_m.max_group_ece, ", cal_ok=", final_cw.layer_m.ood_cal_ok, ")\n");
        for ti in 0..5 {
            let m = tms[ti];
            let st_s: const u8[:] = if m.tactic_id == win_tid { "WINNER" }
                                    else if m.pruned_by_ratchet { "PRUNED" }
                                    else if m.switched_out { "SWITCHED" }
                                    else { "SURVIVED" };
            format(out, "  ", m.tactic_id, ". ", gfork_opt::meta_tactic_name(m.tactic_id),
                   " | auroc=", m.auroc, " brier=", m.brier, " ece=", m.ece,
                   " MagSaviW=", m.mag_savi_w, " rawMDL=", m.raw_mdl_gain_bits,
                   " netMDL=", m.net_mdl_gain_bits, " lat_us=", m.avg_lat_us,
                   " bytes=", m.model_bytes, " [", st_s, "]\n");
        }
    }
    return 0;
}

// `gmem sdlc replay-episodes`: prequentially replays `.gfork/episodes/*.jsonl` in chronological order
// (deduplicating `verify`+`merge`, loading REAL cones from `sdlc.jsonl`, wiring all Tier-3 teaches into `c_teach`,
// and unfreezing `m_mi`/`m_gden`/`c_bias`), sealing `PRE -> POST` into `.gfork/episodes.roots.jsonl`!
fn sdlc_meta_replay_episodes(root_dir: const u8[:], as_json: bool, out: u8[>..]&) -> i64 {
    out.clear();
    var prev_cw = ConsultantWeights {};
    let has_prev = sdlc_meta_load_weights(root_dir, prev_cw);
    let hp = if has_prev { prev_cw.layer_m.hp } else { MetaHyperParams {} };

    var rows: EpisodeRow[>..] = [];
    var n_dedup: i64 = 0;
    var n_charter_t: i64 = 0;
    var n_teach: i64 = 0;
    let n_replayed = sdlc_meta_load_live_episodes(root_dir, rows, n_dedup, n_charter_t, n_teach);

    var cw = ConsultantWeights {};
    cw.crown.tau_f = hp.tau_f as! f32;
    cw.layer_m = if has_prev { prev_cw.layer_m } else { LayerMState {} };
    cw.layer_m.hp = hp;
    // Reset anchor validity after weight reset so untrained defaults never bypass `mixview_anchor_valid`!
    cw.layer_m.frozen_schema_ver = 0;
    cw.layer_m.frozen_auroc = 0.5;
    cw.layer_m.mix_w_adapt = 0.50;
    cw.layer_m.mix_w_frozen = 0.50;

    var mmr = blake3::CompactMmr {};
    blake3::mmr_init(mmr);
    var roots_buf: u8[>..] = [];
    var preds: f64[>..] = [];
    var labels: i32[>..] = [];
    preds.resize(rows.len, 0.5);
    labels.resize(rows.len, 0);
    var ms = gfork_opt::mag_savi_init(0.05);
    var pos_seen: i64 = 0;
    var brier_sum: f64 = 0.0;
    var ll_cand: f64 = 0.0;
    var ll_base: f64 = 0.0;

    for i in 0..rows.len {
        let r = rows[i];
        var tk_s: u8[>..] = [];
        if r.ticket_len > 0 { tk_s.append(r.ticket_id[0..r.ticket_len]); }
        else { format(tk_s, "ep-", i + 1); }
        let pk, pc, pm = ensemble_predict3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, hp.feat_mask);
        let p_ens = (pk + pc + pm) / 3.0;
        let y = r.label as f64;
        let p_base = (pos_seen + 1.0) / (i + 2.0);
        preds[i] = p_ens;
        labels[i] = r.label;
        brier_sum += (p_ens - y) * (p_ens - y);
        let lc = bce_bits(p_ens, y);
        let lb = bce_bits(p_base, y);
        ll_cand += lc;
        ll_base += lb;
        let _ = gfork_opt::mag_savi_update(ms, lc, lb, BCE_MAX_DIFF_BITS);
        if r.label != 0 { pos_seen += 1; }

        let d_pre = compute_seal_digest("PRE", tk_s[..], pk, pc, pm, -1, 0, "");
        let _ = blake3::mmr_append(mmr, d_pre);
        var pre_hex: u8[>..] = []; blake3::to_hex(d_pre, pre_hex);
        let mr_pre = blake3::mmr_root(mmr);
        var r_pre: u8[>..] = []; blake3::to_hex(mr_pre, r_pre);
        format_episode_seal_line(roots_buf, "PRE", tk_s[..], pk, pc, pm, -1, 0, "", pre_hex[..], r_pre[..]);

        let d_post = compute_seal_digest("POST", tk_s[..], pk, pc, pm, r.label, r.blame_mask, pre_hex[..]);
        let _ = blake3::mmr_append(mmr, d_post);
        var post_hex: u8[>..] = []; blake3::to_hex(d_post, post_hex);
        let mr_post = blake3::mmr_root(mmr);
        var r_post: u8[>..] = []; blake3::to_hex(mr_post, r_post);
        format_episode_seal_line(roots_buf, "POST", tk_s[..], pk, pc, pm, r.label, r.blame_mask,
                                 pre_hex[..], post_hex[..], r_post[..]);

        ensemble_update3(cw, r.bpl, r.cnb, r.churn, r.feats, r.mi, r.gden, y, hp, r.is_teach, r.ips_w);
    }
    cw.crown.teach_count += n_charter_t as! i32;
    if rows.len > 0 {
        cw.layer_m.ood_n = rows.len;
        cw.layer_m.ood_pos = pos_seen;
        cw.layer_m.ood_auroc = compute_auroc(preds[..], labels[..]);
        cw.layer_m.ood_brier = brier_sum / rows.len;
        cw.layer_m.ood_ece = compute_ece(preds[..], labels[..]);
        cw.layer_m.ood_max_group_ece = compute_max_group_ece(preds[..], labels[..], rows[..], 0, 8);
        cw.layer_m.ood_mag_savi = gfork_opt::mag_savi_wealth(ms);
        cw.layer_m.ood_mdl_gain = ll_base - ll_cand;
        cw.layer_m.ood_cal_ok = sdlc_meta_cal_ok(rows.len, cw.layer_m.ood_ece,
                                                 cw.layer_m.ood_max_group_ece, cw.layer_m.ood_auroc);
    }

    var sroot: u8[>..] = [];
    if !sdlc_resolve_state_root(root_dir, sroot) { return 1; }
    var gdir: u8[>..] = [];
    fs::join(gdir, sroot[..], ".gfork");
    let _ = fs::make_dirs(gdir[..]);
    var rpath: u8[>..] = [];
    fs::join(rpath, gdir[..], "episodes.roots.jsonl");
    if n_replayed > 0 {
        var ltok: u8[>..] = [];
        var lwait: i64 = 0;
        if !sdlc_dir_lock_acquire(sroot[..], "meta", 5000, 60000, ltok, lwait) {
            return 1;
        }
        defer { let _ = sdlc_dir_lock_release(sroot[..], "meta", ltok[..]); };
        if !write_file_atomic(rpath[..], roots_buf[..]) || !sdlc_meta_save_weights_unlocked(sroot[..], cw) {
            return 1;
        }
    }

    var ls = LeaderboardSummary {};
    sdlc_leaderboard_compute(root_dir, "", ls);
    if as_json {
        format(out, "{\"ok\":true,\"verb\":\"sdlc\",\"sub\":\"replay-episodes\",\"episodes\":", n_replayed,
               ",\"deduped\":", n_dedup, ",\"teach_episodes\":", n_teach,
               ",\"c_teach\":", cw.crown.teach_count, ",\"pos_labels\":", pos_seen,
               ",\"pre_seals\":", ls.n_pre, ",\"post_seals\":", ls.n_post,
               ",\"ood_auroc\":");
        json::format_number(out, cw.layer_m.ood_auroc);
        out.append(",\"brier_kolmo\":"); json::format_number(out, ls.brier_k);
        out.append(",\"brier_crown\":"); json::format_number(out, ls.brier_c);
        out.append(",\"brier_metait\":"); json::format_number(out, ls.brier_m);
        out.append("}\n");
    } else {
        format(out, "gmem sdlc replay-episodes: replayed=", n_replayed, " deduped=", n_dedup,
               " teach=", n_teach, " pos=", pos_seen, " seals=", ls.n_post,
               " auroc=", cw.layer_m.ood_auroc, " brier=[kolmo=", ls.brier_k,
               ", crown=", ls.brier_c, ", metait=", ls.brier_m, "]\n");
    }
    return 0;
}
