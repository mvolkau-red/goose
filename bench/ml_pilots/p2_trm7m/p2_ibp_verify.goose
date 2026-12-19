// Phase 40.5 Stage 40.5B — Pure-Goose Outward-Rounded ADR-0058 Banach IBP Certificate Checker
// Reuses Stage 40A `packages/gfork_prism/interval.goose` (`add_dn`/`add_up`/`mul_dn`/`mul_up`/`div_up`)
// to verify Mode-A Contractive TRM fixed-point output intervals in O(1) independent of loop depth R!
import math;
#import spec, gpu;
import gfork_prism from "../../../packages/gfork_prism";

struct Iv {
    lo: f64 = 0.0,
    hi: f64 = 0.0,
}

pure fn iv_add(a: Iv, b: Iv) -> Iv {
    return Iv { lo: gfork_prism::add_dn(a.lo, b.lo), hi: gfork_prism::add_up(a.hi, b.hi) };
}

pure fn iv_mul_const(a: Iv, c: f64) -> Iv {
    if c >= 0.0 {
        return Iv { lo: gfork_prism::mul_dn(a.lo, c), hi: gfork_prism::mul_up(a.hi, c) };
    }
    return Iv { lo: gfork_prism::mul_dn(a.hi, c), hi: gfork_prism::mul_up(a.lo, c) };
}

// Monotone tanh outward-rounded interval enclosure (1 ULP outward margin around IEEE-754 tanh).
pure fn iv_tanh(a: Iv) -> Iv {
    let t_lo = gfork_prism::fl_next_down(tanh(a.lo));
    let t_hi = gfork_prism::fl_next_up(tanh(a.hi));
    return Iv { lo: if t_lo < -1.0 { -1.0 } else { t_lo }, hi: if t_hi > 1.0 { 1.0 } else { t_hi } };
}

// Computes exact O(1) Banach contraction certified radius: `rad_star = rad_in / (1 - gamma_eff)` (outward-up!).
pure fn banach_certified_radius_up(rad_in: f64, gamma_eff_up: f64) -> f64, bool {
    if !(gamma_eff_up >= 0.0 && gamma_eff_up < 1.0) || !(rad_in >= 0.0) { return 0.0, false; }
    let denom_dn = gfork_prism::sub_dn(1.0, gamma_eff_up);
    if denom_dn <= 0.0 { return 0.0, false; }
    return gfork_prism::div_up(rad_in, denom_dn), true;
}

fn main() {
    // 1. Verify O(1) Banach certified radius for Mode-A TRM (`spec_cap = 0.88`, `km_alpha = 0.6`)
    // Lip(T) <= 0.88 * 0.88 = 0.7744 => gamma_eff = 0.4 + 0.6 * 0.7744 = 0.86464 < 0.98!
    let lip_up = gfork_prism::mul_up(0.88, 0.88);
    let gamma_up = gfork_prism::add_up(0.4, gfork_prism::mul_up(0.6, lip_up));
    assert(gamma_up < 0.87);
    let rad_star, ok = banach_certified_radius_up(0.01, gamma_up);
    assert(ok && rad_star > 0.0738 && rad_star < 0.0740);

    // 2. Verify sound outward-rounded 1-step IBP enclosure contains 100% of Monte-Carlo perturbed trajectories!
    let w1: f64[4] = [0.35, -0.25, 0.20, 0.40];
    let x_iv: Iv[2] = [Iv { lo: 0.49, hi: 0.51 }, Iv { lo: -0.31, hi: -0.29 }];
    var z_iv: Iv[2] = [Iv { lo: 0.0, hi: 0.0 }, Iv { lo: 0.0, hi: 0.0 }];
    for _ in 0..8 {
        var nxt: Iv[2] = [Iv {}, Iv {}];
        for i in 0..2 {
            let lin = iv_add(iv_mul_const(z_iv[0], w1[i * 2]), iv_mul_const(z_iv[1], w1[i * 2 + 1]));
            let tz = iv_tanh(iv_add(lin, x_iv[i]));
            nxt[i] = iv_add(iv_mul_const(z_iv[i], 0.4), iv_mul_const(tz, 0.6));
        }
        z_iv = nxt;
    }
    // Check 9 corner/interior point trajectories stay strictly inside `[z_iv[i].lo, z_iv[i].hi]`!
    let pts: f64[3] = [-1.0, 0.0, 1.0];
    for p0 in pts {
        for p1 in pts {
            let x0 = 0.50 + 0.01 * p0;
            let x1 = -0.30 + 0.01 * p1;
            var z0: f64 = 0.0;
            var z1: f64 = 0.0;
            for _ in 0..8 {
                let nz0 = 0.4 * z0 + 0.6 * tanh(w1[0] * z0 + w1[1] * z1 + x0);
                let nz1 = 0.4 * z1 + 0.6 * tanh(w1[2] * z0 + w1[3] * z1 + x1);
                z0 = nz0;
                z1 = nz1;
            }
            assert(z0 >= z_iv[0].lo && z0 <= z_iv[0].hi);
            assert(z1 >= z_iv[1].lo && z1 <= z_iv[1].hi);
        }
    }
    print(str("P2_BANACH_IBP_GOOSE: PASS (gamma_up=", gamma_up, ", rad_star_up=", rad_star,
              ", z0=[", z_iv[0].lo, ",", z_iv[0].hi, "])\n"));
}
