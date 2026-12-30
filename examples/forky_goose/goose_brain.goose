// FORKY-GOOSE: Certified Squad Tactical AI Brain (`examples/forky_goose/goose_brain.goose`)
// Thin game-specific adapter over shared `packages/gfork_ml/squad_trm.goose` (`54B-MHC-TRM-LOOP` + `54B-TITANS-FASTWEIGHT`).
namespace goose_brain;

import gfork_ml;

const BRAIN_IN: i64 = gfork_ml::SQUAD_IN;

// Coordinated Goose Squad Tactics
const ACT_FLANK_PRESSURE:  i64 = 0; // Pincer flank & close to mid-range
const ACT_LEAP_HIGHGROUND: i64 = 1; // Double-wing jump onto ridge/bridge/pavilion
const ACT_HONK_DEFLECT:    i64 = 2; // Cast defensive honk shockwave & rush
const ACT_KITE_SNIPE:      i64 = 3; // Widen distance & dodge behind puff trees

fn init_squad_brain(br: gfork_ml::SquadTrmBrain&, seed: u64 = 7077) {
    gfork_ml::squad_trm_init(br, seed ^ 0x54B016C0FFEE, 0.45, -0.35, 0.25);
    // Anchor strong interpretable tactical channels into the 4 quadrants of hidden state `z[0..15]`
    br.w_in[0 * BRAIN_IN + 0]  =  1.25; br.w_in[1 * BRAIN_IN + 6]  =  0.95; // Far + flank -> FLANK_PRESSURE
    br.w_in[4 * BRAIN_IN + 2]  = -1.35; br.w_in[5 * BRAIN_IN + 5]  =  1.15; // Below player / airborne -> LEAP_HIGHGROUND
    br.w_in[8 * BRAIN_IN + 3]  =  1.65; br.w_in[9 * BRAIN_IN + 0]  = -0.90; // Incoming fork / close -> HONK_DEFLECT
    br.w_in[12 * BRAIN_IN + 1] = -1.45; br.w_in[13 * BRAIN_IN + 4] =  0.85; // Low HP / fast player -> KITE_SNIPE
}

fn decide_tactic(br: gfork_ml::SquadTrmBrain&, x: const f64[8]&) -> i64, f64, i64 {
    let a, c, s = gfork_ml::squad_trm_decide(br, x, 1.0);
    return a, c, s;
}

fn observe_combat_outcome(br: gfork_ml::SquadTrmBrain&, x: const f64[8]&, rewarded_act: i64) {
    gfork_ml::squad_trm_observe(br, x, rewarded_act);
}
