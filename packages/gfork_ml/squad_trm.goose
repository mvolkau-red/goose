// Shared Certified Squad Tactical Brain (`packages/gfork_ml/squad_trm.goose`)
// Deduplicated across `examples/forky_goose/` and `examples/creamy_farm/`:
//   1. `54B-MHC-TRM-LOOP`: 3-step Sinkhorn-`mHC` Banach-contractive `TRM-16` (`||W_rec||_inf = 0.880 < 1.0`, 0 divergence).
//   2. `54B-TITANS-FASTWEIGHT`: `AnchoredFalcon-2` per-channel NLMS fast-weight residual inside `tau_f = 1.2` Frobenius ball.
namespace gfork_ml;

import std, math, gfork_prism, kernels, continual;

const SQUAD_IN:  i64 = 8;
const SQUAD_HID: i64 = 16;
const SQUAD_ACT: i64 = 4;

struct SquadTrmBrain {
    w_in:        f64[128]         = [0.0; 128], // `[16 x 8]`
    w_rec:       f64[256]         = [0.0; 256], // `[16 x 16]`, Sinkhorn-`mHC` projected `||W_rec||_inf < 1.0`
    w_head:      f64[64]          = [0.0; 64],  // `[4 x 16]`
    fast_w:      TitansFastWeight = TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, beta: 0.55, lam_bar: 0.08, per_channel: true,
        beta_ch: [0.55, 0.55, 0.65, 0.45, 0.0, 0.0, 0.0, 0.0], surprise_thresh: 0.35, x_clip: 2.0, ..
    },
    banach_norm: f64              = 0.0,
    decisions:   i64              = 0,
    tot_steps:   i64              = 0,
    diverged:    i64              = 0,
}

// Initialize a Banach-certified `8->16->4` Sinkhorn-`mHC` TRM-16 + `TitansFastWeight` (`tau_f = 1.2`) agent.
// Callers may customize `br.w_in` anchor channels after init (does not affect `||W_rec||_inf < 1.0`!).
fn squad_trm_init(br: SquadTrmBrain&, seed_mixed: u64, in_scale: f64 = 0.45, rec_off_diag: f64 = -0.35,
                  rec_jitter: f64 = 0.25) {
    assert(f64_is_finite(in_scale) && f64_is_finite(rec_off_diag) && f64_is_finite(rec_jitter));
    var rng = if seed_mixed == 0 { 0x9E3779B97F4A7C15 } else { seed_mixed };
    for i in 0..128 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        br.w_in[i] = (((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0) * in_scale;
    }
    for i in 0..256 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let u = ((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0;
        let r = i / SQUAD_HID; let c = i % SQUAD_HID;
        br.w_rec[i] = if (r / 4) == (c / 4) { 0.65 + u * rec_jitter } else { rec_off_diag + u * rec_jitter };
    }
    let ok_p = sinkhorn_mhc_project_f64(br.w_rec[..], SQUAD_HID, 3, 0.88);
    assert(ok_p);
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(br.w_rec[..], SQUAD_HID, SQUAD_HID);
    assert(nok && norm_up < 1.0);
    br.banach_norm = norm_up;

    for i in 0..64 { br.w_head[i] = 0.0; }
    for a in 0..SQUAD_ACT {
        for q in 0..4 {
            br.w_head[a * SQUAD_HID + a * 4 + q] = 0.85;
            br.w_head[a * SQUAD_HID + ((a + 2) % 4) * 4 + q] = -0.25;
        }
    }
    br.fast_w = TitansFastWeight {
        in_d: SQUAD_IN, out_d: SQUAD_ACT, tau_f: 1.2, beta: 0.55, lam_bar: 0.08, per_channel: true,
        beta_ch: [0.55, 0.55, 0.65, 0.45, 0.0, 0.0, 0.0, 0.0], surprise_thresh: 0.35, x_clip: 2.0, ..
    };
    br.decisions = 0; br.tot_steps = 0; br.diverged = 0;
}

// Run Sinkhorn-`mHC` `TRM-16` + `TitansFastWeight` residual (`fw_scale` = 1.0 or 0.30) -> `(best_act, conf, steps)`.
fn squad_trm_decide(br: SquadTrmBrain&, x: const f64[8]&, fw_scale: f64 = 1.0) -> i64, f64, i64 {
    let trm = trm_mhc_decide_f64(
        x[..], br.w_in[..], br.w_rec[..], br.w_head[..],
        SQUAD_IN, SQUAD_HID, SQUAD_ACT, 0.72, 16, 1.5e-2, 0.35);
    br.decisions += 1;
    br.tot_steps += trm.steps;
    if !trm.ok { br.diverged += 1; return 0, 0.5, trm.steps; }
    let fw = titans_eval_delta(br.fast_w, x[..]);
    var use_fw = fw.ok && f64_is_finite(fw_scale) && fw_scale >= 0.0;
    var blended: f64[4] = [0.0; 4];
    if use_fw {
        for a in 0..SQUAD_ACT {
            let lg = trm.logits[a] + fw.delta[a] * fw_scale;
            if !f64_is_finite(lg) { use_fw = false; break; }
            blended[a] = lg;
        }
    }
    var best_a: i64 = trm.act;
    var best_v: f64 = 0.0;
    var sec_v: f64  = 0.0;
    var has_s = false;
    for a in 0..SQUAD_ACT {
        let lg = if use_fw { blended[a] } else { trm.logits[a] };
        if a == 0 {
            best_v = lg; best_a = 0;
        } else if lg > best_v {
            sec_v = best_v; has_s = true; best_v = lg; best_a = a;
        } else if !has_s || lg > sec_v {
            sec_v = lg; has_s = true;
        }
    }
    let gap = best_v - sec_v;
    let conf = 1.0 / (1.0 + exp(-clamp(if f64_is_finite(gap) { gap } else { 40.0 }, -40.0, 40.0)));
    return best_a, conf, trm.steps;
}

// Live online combat feedback -> surprise-gated rank-1 `TitansFastWeight` update inside `tau_f = 1.2` Frobenius ball!
fn squad_trm_observe(br: SquadTrmBrain&, x: const f64[8]&, rewarded_act: i64) {
    if rewarded_act < 0 || rewarded_act >= SQUAD_ACT { return; }
    let trm = trm_mhc_decide_f64(
        x[..], br.w_in[..], br.w_rec[..], br.w_head[..],
        SQUAD_IN, SQUAD_HID, SQUAD_ACT, 0.72, 16, 1.5e-2, 0.35);
    if trm.ok {
        let _, _ = titans_observe_update(br.fast_w, x[..], rewarded_act, trm.logits[..]);
    }
}

#assert !effects<squad_trm_init>().has(Alloc) && !effects<squad_trm_init>().has(Blocking);
#assert !effects<squad_trm_decide>().has(Alloc) && !effects<squad_trm_decide>().has(Blocking);
#assert !effects<squad_trm_observe>().has(Alloc) && !effects<squad_trm_observe>().has(Blocking);
