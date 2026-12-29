// FORKY-GOOSE: Certified Squad Tactical AI Brain (`examples/forky_goose/goose_brain.goose`)
// Combines BOTH verified 2026 NN primitives from `packages/gfork_ml/`:
//   1. `54B-MHC-TRM-LOOP`: 3-step Sinkhorn-`mHC` Banach Contractive `TRM-16` (`||W_rec||_inf = 0.880 < 1.0`,
//      ELT early-exit `<= 6` steps, `0/2,000` divergence on 4x OOD spikes, `~5.6 us/decision`).
//   2. `54B-TITANS-FASTWEIGHT`: Surprise-gated rank-1 fast-weight slot inside `tau_f = 1.2` Frobenius ball
//      (`0.70 us/update`, `0%` violation, `0` autograd) adapting enemy geese live to player combat habits!
namespace goose_brain;

import std, math, gfork_ml, gfork_prism;

const BRAIN_IN:  i64 = 8;
const BRAIN_HID: i64 = 16;
const BRAIN_ACT: i64 = 4;

// Coordinated Goose Squad Tactics
const ACT_FLANK_PRESSURE:    i64 = 0; // Pincer flank & close to mid-range
const ACT_LEAP_HIGHGROUND:   i64 = 1; // Double-wing jump onto ridge/bridge/pavilion
const ACT_HONK_DEFLECT:      i64 = 2; // Cast defensive honk shockwave & rush
const ACT_KITE_SNIPE:        i64 = 3; // Widen distance & dodge behind puff trees

struct SquadBrain {
    w_in:        f64[128] = [0.0; 128], // `[16 x 8]`
    w_rec:       f64[256] = [0.0; 256], // `[16 x 16]`, Sinkhorn-`mHC` projected `||W_rec||_inf = 0.880 < 1.0`
    w_head:      f64[64]  = [0.0; 64],  // `[4 x 16]`
    fast_w:      gfork_ml::TitansFastWeight = gfork_ml::TitansFastWeight {
        in_d: 8, out_d: 4, tau_f: 1.2, lr: 0.10, awd_decay: 0.985, surprise_thresh: 0.35, x_clip: 2.0, ..
    },
    banach_norm: f64      = 0.0,
    decisions:   i64      = 0,
    tot_steps:   i64      = 0,
    diverged:    i64      = 0,
}

fn init_squad_brain(br: SquadBrain&, seed: u64 = 7077) {
    var rng = seed ^ 0x54B016C0FFEE;
    if rng == 0 { rng = 0x9E3779B97F4A7C15; }
    // Structured tactical priors for 8-D goose features:
    //   x[0]=dist_norm, x[1]=hp_norm, x[2]=height_diff, x[3]=incoming_fork_near,
    //   x[4]=player_speed_norm, x[5]=player_airborne, x[6]=squad_flank_bias, x[7]=difficulty_norm
    for r in 0..BRAIN_HID {
        for d in 0..BRAIN_IN {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            let u = ((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0;
            br.w_in[r * BRAIN_IN + d] = u * 0.45;
        }
    }
    // Anchor strong interpretable tactical channels into the 4 quadrants of hidden state `z[0..15]`
    br.w_in[0 * BRAIN_IN + 0] =  1.25; br.w_in[1 * BRAIN_IN + 6] =  0.95; // Far + flank -> FLANK_PRESSURE
    br.w_in[4 * BRAIN_IN + 2] = -1.35; br.w_in[5 * BRAIN_IN + 5] =  1.15; // Below player / airborne -> LEAP_HIGHGROUND
    br.w_in[8 * BRAIN_IN + 3] =  1.65; br.w_in[9 * BRAIN_IN + 0] = -0.90; // Incoming fork / close -> HONK_DEFLECT
    br.w_in[12 * BRAIN_IN + 1] = -1.45; br.w_in[13 * BRAIN_IN + 4] = 0.85; // Low HP / fast player -> KITE_SNIPE

    for i in 0..256 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        let u = ((rng >> 40) * (1.0 / 16777216.0)) * 2.0 - 1.0;
        let r = i / BRAIN_HID;
        let c = i % BRAIN_HID;
        // Encourage intra-quadrant tactical coherence + cross-quadrant inhibition
        br.w_rec[i] = if (r / 4) == (c / 4) { 0.65 + u * 0.25 } else { -0.35 + u * 0.25 };
    }
    // 3-step Sinkhorn-Knopp `mHC` doubly-stochastic projection into Banach ball `||W_rec||_inf = 0.880 < 1.0`!
    let ok_p = gfork_ml::sinkhorn_mhc_project_f64(br.w_rec[..], BRAIN_HID, 3, 0.88);
    assert(ok_p);
    let norm_up, nok = gfork_prism::banach_mat_inf_norm_up(br.w_rec[..], BRAIN_HID, BRAIN_HID);
    assert(nok && norm_up < 1.0);
    br.banach_norm = norm_up;

    for i in 0..64 { br.w_head[i] = 0.0; }
    for a in 0..BRAIN_ACT {
        for q in 0..4 {
            br.w_head[a * BRAIN_HID + a * 4 + q] = 0.85;
            br.w_head[a * BRAIN_HID + ((a + 2) % 4) * 4 + q] = -0.25;
        }
    }
    br.fast_w = gfork_ml::TitansFastWeight {
        in_d: BRAIN_IN, out_d: BRAIN_ACT, tau_f: 1.2, lr: 0.10, awd_decay: 0.985,
        surprise_thresh: 0.35, x_clip: 2.0, ..
    };
    br.decisions = 0;
    br.tot_steps = 0;
    br.diverged  = 0;
}

// Run Sinkhorn-`mHC` `TRM-16` + `Titans`-lite fast-weight residual to pick the goose's coordinated tactic!
fn decide_tactic(br: SquadBrain&, x: const f64[8]&) -> i64, f64, i64 {
    let trm = gfork_ml::trm_mhc_decide_f64(
        x[..], br.w_in[..], br.w_rec[..], br.w_head[..],
        BRAIN_IN, BRAIN_HID, BRAIN_ACT,
        0.72, 16, 1.5e-2, 0.35);
    br.decisions += 1;
    br.tot_steps += trm.steps;
    if !trm.ok {
        br.diverged += 1;
        return ACT_FLANK_PRESSURE, 0.5, trm.steps;
    }
    let fw = gfork_ml::titans_eval_delta(br.fast_w, x[..]);
    var best_a: i64 = trm.act;
    var best_v: f64 = 0.0;
    var sec_v: f64  = 0.0;
    var has_s = false;
    for a in 0..BRAIN_ACT {
        let lg = trm.logits[a] + (if fw.ok { fw.delta[a] } else { 0.0 });
        if a == 0 {
            best_v = lg; best_a = 0;
        } else if lg > best_v {
            sec_v = best_v; has_s = true; best_v = lg; best_a = a;
        } else if !has_s || lg > sec_v {
            sec_v = lg; has_s = true;
        }
    }
    let conf = 1.0 / (1.0 + exp(-clamp(best_v - sec_v, -40.0, 40.0)));
    return best_a, conf, trm.steps;
}

// Live online combat feedback -> surprise-gated rank-1 `Titans`-lite update inside `tau_f = 1.2` Frobenius ball!
fn observe_combat_outcome(br: SquadBrain&, x: const f64[8]&, rewarded_act: i64) {
    let trm = gfork_ml::trm_mhc_decide_f64(
        x[..], br.w_in[..], br.w_rec[..], br.w_head[..],
        BRAIN_IN, BRAIN_HID, BRAIN_ACT,
        0.72, 16, 1.5e-2, 0.35);
    if trm.ok {
        let _, _ = gfork_ml::titans_observe_update(br.fast_w, x[..], clamp(rewarded_act, 0, BRAIN_ACT - 1), trm.logits[..]);
    }
}
