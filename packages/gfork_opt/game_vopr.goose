// 98/2 Executable Game-Feel & Balance VOPR Gate (`packages/gfork_opt/game_vopr.goose`)
// (`PR2-FEEL-VOPR`: supersedes unverified prose game-design checklists with machine-falsifiable invariants!)
// Mechanically checks `@gognaa`'s "3 Common mistake" failure modes (`G1..G7`) + `cbf_certify_quadratic` escape proof:
//   G1 (Anti-Spam #3):    Repeating 1 move must NOT climb combo (`spam_max_combo <= 1`)
//   G2 (Non-Dom #5/#7):   No single hero/loadout dominates (`max_share <= 0.48` & `min_score > 0.0`)
//   G3 (Telegraph #9):    Every AI attack warns the player (`min_telegraph_s >= 0.20`)
//   G4 (Escape CBF #12):  Outward-rounded Interval-Krawczyk `cbf_certify_quadratic` certifies arena escape (`player_v > hazard_v`)
//   G5 (Instant Retry #14): In-memory reset `< 2.0 ms` AND bit-exact BLAKE3 clean slate (`reset_bit_exact`)
//   G6 (Spike Bound #10): Power spike / parry overdrive reachable (`> 0`) and bounded (`<= 0.35` duty-cycle)
//   G7 (Pacing #18):      Non-flat 3-sec intensity crest factor (`>= 1.35`, never nonstop noise)
namespace gfork_opt;

import std, math, cbf, gfork_prism;

struct GameVoprMetrics {
    spam_max_combo:  i32    = 0,
    hero_scores:     f64[4] = [0.0; 4],
    hero_n:          i64    = 4,
    min_telegraph_s: f64    = 0.0,
    arena_radius:    f64    = 12.0,
    player_speed:    f64    = 7.0,
    hazard_speed:    f64    = 3.0,
    reset_ms:        f64    = 99.0,
    reset_bit_exact: bool   = false,
    spike_duty:      f64    = 0.0,
    crest_factor:    f64    = 1.0,
}

struct GameVoprReport {
    g1_no_spam:     bool = false,
    g2_balanced:    bool = false,
    g3_telegraph:   bool = false,
    g4_cbf_escape:  bool = false,
    g5_fast_reset:  bool = false,
    g6_spike_bound: bool = false,
    g7_pacing:      bool = false,
    max_hero_share: f64  = 0.0,
    cbf_margin_lo:  f64  = -1.0,
    pass_all:       bool = false,
}

// Certifies 2D circular arena escape using outward-rounded Interval-Krawczyk `cbf_certify_quadratic`:
// Closed-loop inward return `x_dot = -(player_speed / R) * x + drift` where `||drift|| <= hazard_speed`
// must satisfy `L_f h + alpha * h > 0` across `[-R, R]^2` for `h(x) = R^2 - ||x||^2`!
// Fails closed on `radius <= 0.5`, `player_speed <= hazard_speed`, negative speeds, or any non-finite/overflow!
fn game_vopr_cert_escape_cbf(radius: f64, player_speed: f64, hazard_speed: f64) -> bool, f64 {
    if !is_finite(radius) || !is_finite(player_speed) || !is_finite(hazard_speed) { return false, -1.0; }
    if !(radius > 0.5) || !(player_speed > 0.0) || !(hazard_speed >= 0.0) || !(player_speed > hazard_speed) {
        return false, -1.0;
    }
    let r2 = radius * radius;
    let k = player_speed / radius;
    let alpha = 2.0 * k;
    if !is_finite(r2) || !is_finite(k) || !is_finite(alpha) { return false, -1.0; }
    // Diagonal radial feedback gain `k = player_speed / radius` vs worst-case drift `(hazard_speed, 0)` on `[-R, R]^2`.
    // With `alpha = 2*k`, `L_f h + alpha*h = 2*k*R^2 - 2*v_h*x_0 >= 2*R*(v_p - v_h) > 0` iff `v_p > v_h`!
    let center: f64[2] = [0.0, 0.0];
    let a_cl: f64[4]   = [-k, 0.0, 0.0, -k];
    let drift: f64[2]  = [hazard_speed, 0.0];
    let mut_box = CbfBox {
        dim: 2,
        x: [
            gfork_prism::Iv { lo: -radius, hi: radius },
            gfork_prism::Iv { lo: -radius, hi: radius },
            gfork_prism::Iv {}, gfork_prism::Iv {},
            gfork_prism::Iv {}, gfork_prism::Iv {},
            gfork_prism::Iv {}, gfork_prism::Iv {},
        ],
    };
    let cert = cbf_certify_quadratic(mut_box, center[..], r2, a_cl[..], drift[..], alpha, 512);
    if !cert.certified || !is_finite(cert.min_margin_lo) || !(cert.min_margin_lo > 0.0) {
        return false, if is_finite(cert.min_margin_lo) { min(cert.min_margin_lo, -1.0e-12) } else { -1.0 };
    }
    return true, cert.min_margin_lo;
}

fn game_vopr_eval(m: const GameVoprMetrics&) -> GameVoprReport {
    var r = GameVoprReport {};
    r.g1_no_spam = m.spam_max_combo >= 0 && m.spam_max_combo <= 1;

    if m.hero_n >= 1 && m.hero_n <= 4 {
        let hn = m.hero_n;
        var tot: f64 = 0.0;
        var mx: f64 = 0.0;
        var mn: f64 = 1.0e30;
        var scores_ok = true;
        for i in 0..hn {
            let v = m.hero_scores[i];
            if !is_finite(v) || v < 0.0 { scores_ok = false; break; }
            tot += v;
            if v > mx { mx = v; }
            if v < mn { mn = v; }
        }
        if scores_ok && is_finite(tot) && tot > 1.0e-6 {
            r.max_hero_share = mx / tot;
            let max_allowed = if hn == 1 { 1.0 } else { min(0.65, (1.0 / hn) * 1.92) };
            r.g2_balanced = mn > 0.0 && r.max_hero_share <= max_allowed;
        }
    }

    r.g3_telegraph = is_finite(m.min_telegraph_s) && m.min_telegraph_s >= 0.20;
    let cbf_ok, cbf_lo = game_vopr_cert_escape_cbf(m.arena_radius, m.player_speed, m.hazard_speed);
    r.g4_cbf_escape = cbf_ok;
    r.cbf_margin_lo = cbf_lo;
    r.g5_fast_reset = m.reset_bit_exact && is_finite(m.reset_ms) && m.reset_ms >= 0.0 && m.reset_ms <= 2.0;
    r.g6_spike_bound = is_finite(m.spike_duty) && m.spike_duty > 0.0 && m.spike_duty <= 0.35;
    r.g7_pacing = is_finite(m.crest_factor) && m.crest_factor >= 1.35 && m.crest_factor <= 6.0;
    r.pass_all = r.g1_no_spam && r.g2_balanced && r.g3_telegraph && r.g4_cbf_escape
              && r.g5_fast_reset && r.g6_spike_bound && r.g7_pacing;
    return r;
}

// Self-test mutant gate (`GM1..GM6`): proves `game_vopr_eval` KILLS all 6 @gognaa Common Mistake mutants (`0` survivors)!
fn game_vopr_self_test() -> bool {
    let base = GameVoprMetrics {
        spam_max_combo:  1,
        hero_scores:     [0.24, 0.26, 0.23, 0.27],
        hero_n:          4,
        min_telegraph_s: 0.25,
        arena_radius:    12.0,
        player_speed:    7.2,
        hazard_speed:    2.5,
        reset_ms:        0.18,
        reset_bit_exact: true,
        spike_duty:      0.14,
        crest_factor:    1.62,
    };
    if !game_vopr_eval(base).pass_all { return false; }

    // GM1: Infinite single-move spam combo
    var m1 = base; m1.spam_max_combo = 5;
    if game_vopr_eval(m1).g1_no_spam { return false; }
    // GM2: Dominant 1-hero stomp (90% share)
    var m2 = base; m2.hero_scores = [0.90, 0.04, 0.03, 0.03];
    if game_vopr_eval(m2).g2_balanced { return false; }
    // GM3: Zero-telegraph instant unfair AI fire
    var m3 = base; m3.min_telegraph_s = 0.0;
    if game_vopr_eval(m3).g3_telegraph { return false; }
    // GM4: Un-escapable hazard matching or outrunning player, or collapsed arena `r <= 0.5` (CBF refutation)
    var m4 = base; m4.hazard_speed = 9.0;
    var m4eq = base; m4eq.hazard_speed = base.player_speed;
    var m4r = base; m4r.arena_radius = 0.5;
    if game_vopr_eval(m4).g4_cbf_escape || game_vopr_eval(m4eq).g4_cbf_escape || game_vopr_eval(m4r).g4_cbf_escape {
        return false;
    }
    // GM5: Slow 58 ms world-rebuild reset OR dirty reset leak
    var m5a = base; m5a.reset_ms = 57.8;
    var m5b = base; m5b.reset_bit_exact = false;
    if game_vopr_eval(m5a).g5_fast_reset || game_vopr_eval(m5b).g5_fast_reset { return false; }
    // GM6: Flatline constant-action noise (crest = 1.10) OR permanent god-mode spike (duty = 0.85)
    var m6a = base; m6a.crest_factor = 1.10;
    var m6b = base; m6b.spike_duty = 0.85;
    if game_vopr_eval(m6a).g7_pacing || game_vopr_eval(m6b).g6_spike_bound { return false; }
    return true;
}
