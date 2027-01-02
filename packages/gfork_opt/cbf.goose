// Stage 51A (`CP-190b`): Pure-Goose Interval-Krawczyk Control Barrier Function (`CBF`) Certifier.
// Composes `gfork_prism::Iv` outward-rounded interval arithmetic + branch-and-bound box subdivision
// to certify continuous-time safety invariance:
//   forall x in Domain:  h(x) >= 0  ==>  grad(h)(x) . f_cl(x) + alpha * h(x) >= 0
// Bridges discrete `50A-2` TLA+ `QF_LRA` `Reals` to continuous control envelopes (`SafetyCtrl`, `SECTOR-09`, robotics).
namespace gfork_opt;

import std, math, gfork_prism;

const CBF_MAX_DIM:   i64 = 8;
const CBF_MAX_BOXES: i64 = 4096;

struct CbfBox {
    dim: i64             = 0,
    x:   gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8],
}

struct CbfCert {
    certified:        bool   = false,
    refuted:          bool   = false,
    boxes_checked:    i64    = 0,
    boxes_pruned:     i64    = 0,
    boxes_contracted: i64    = 0,
    min_margin_lo:    f64    = 0.0,
    cex_box:          CbfBox = CbfBox {},
}

pure fn iv_sq(a: gfork_prism::Iv) -> gfork_prism::Iv {
    if !gfork_prism::iv_valid(a) { return gfork_prism::iv_nan(); }
    if a.lo >= 0.0 {
        return gfork_prism::Iv { lo: gfork_prism::mul_dn(a.lo, a.lo), hi: gfork_prism::mul_up(a.hi, a.hi) };
    }
    if a.hi <= 0.0 {
        return gfork_prism::Iv { lo: gfork_prism::mul_dn(a.hi, a.hi), hi: gfork_prism::mul_up(a.lo, a.lo) };
    }
    let m = max(-a.lo, a.hi);
    return gfork_prism::Iv { lo: 0.0, hi: gfork_prism::mul_up(m, m) };
}

// Outward-rounded upper bound `u >= sqrt(x)` for `x >= 0` (fail-closed NaN on invalid/negative `x`).
pure fn sqrt_up(x: f64) -> f64 {
    if !gfork_prism::is_finite_f64(x) || x < 0.0 { return gfork_prism::iv_nan().hi; }
    if x == 0.0 { return 0.0; }
    var u = gfork_prism::fl_next_up(sqrt(x));
    if gfork_prism::mul_dn(u, u) < x {
        u = gfork_prism::fl_next_up(u);
    }
    return u;
}

pure fn cbf_box_valid(b: const CbfBox&) -> bool {
    if b.dim <= 0 || b.dim > CBF_MAX_DIM { return false; }
    for d in 0..b.dim {
        if !gfork_prism::iv_valid(b.x[d]) { return false; }
    }
    return true;
}

struct CbfCenteredParts {
    h_iv:  gfork_prism::Iv    = gfork_prism::Iv {},
    phi_m: gfork_prism::Iv    = gfork_prism::Iv {},
    dx:    gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8],
    m:     f64[8]             = [0.0; 8],
    dp:    gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8],
    dm:    gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8],
}

// Shared pure outward-rounded centered Jacobian parts for `phi(x) = grad(h)(x).f_cl(x) + alpha * h(x)`
// so `cbf_eval_quad_box` and `cbf_hc4_contract_unsafe_phi` use the exact same sound enclosures.
pure fn cbf_eval_centered_parts(b: const CbfBox&, center: const f64[:], radius_sq: f64,
                                a_cl: const f64[:], drift: const f64[:], alpha: f64) -> CbfCenteredParts {
    var p = CbfCenteredParts {};
    let dim = b.dim;
    p.h_iv = gfork_prism::Iv { lo: radius_sq, hi: radius_sq };
    for d in 0..dim {
        let cd = gfork_prism::Iv { lo: center[d], hi: center[d] };
        p.dx[d] = gfork_prism::iv_sub(b.x[d], cd);
        p.h_iv = gfork_prism::iv_sub(p.h_iv, iv_sq(p.dx[d]));
        p.m[d] = clamp(0.5 * p.dx[d].lo + 0.5 * p.dx[d].hi, p.dx[d].lo, p.dx[d].hi);
    }
    var h_m = gfork_prism::Iv { lo: radius_sq, hi: radius_sq };
    for d in 0..dim {
        let md = gfork_prism::Iv { lo: p.m[d], hi: p.m[d] };
        h_m = gfork_prism::iv_sub(h_m, iv_sq(md));
    }
    p.phi_m = gfork_prism::iv_mul_const(h_m, alpha);
    for i in 0..dim {
        var f_mi = gfork_prism::Iv { lo: drift[i], hi: drift[i] };
        for j in 0..dim {
            let term = gfork_prism::iv_mul_const(gfork_prism::Iv { lo: p.m[j], hi: p.m[j] }, a_cl[i * dim + j]);
            f_mi = gfork_prism::iv_add(f_mi, term);
        }
        let g_mi = gfork_prism::iv_mul_const(gfork_prism::Iv { lo: p.m[i], hi: p.m[i] }, -2.0);
        p.phi_m = gfork_prism::iv_add(p.phi_m, gfork_prism::iv_mul(g_mi, f_mi));
    }
    // Exact interval partial derivative `d(phi)/d(dx_k) = -2*alpha*dx_k - 2*drift_k - 2*sum_j (A_kj + A_jk)*dx_j`.
    for k in 0..dim {
        var dp_k = gfork_prism::iv_mul_const(p.dx[k], -2.0 * alpha);
        dp_k = gfork_prism::iv_add(dp_k, gfork_prism::Iv { lo: gfork_prism::mul_dn(-2.0, drift[k]),
                                                            hi: gfork_prism::mul_up(-2.0, drift[k]) });
        for j in 0..dim {
            let sym_up = gfork_prism::add_up(a_cl[k * dim + j], a_cl[j * dim + k]);
            let sym_dn = gfork_prism::add_dn(a_cl[k * dim + j], a_cl[j * dim + k]);
            let sym_iv = gfork_prism::Iv { lo: gfork_prism::mul_dn(-2.0, sym_up),
                                           hi: gfork_prism::mul_up(-2.0, sym_dn) };
            dp_k = gfork_prism::iv_add(dp_k, gfork_prism::iv_mul(sym_iv, p.dx[j]));
        }
        p.dp[k] = dp_k;
        p.dm[k] = gfork_prism::Iv {
            lo: gfork_prism::sub_dn(p.dx[k].lo, p.m[k]),
            hi: gfork_prism::sub_up(p.dx[k].hi, p.m[k]),
        };
    }
    return p;
}

// Evaluates quadratic barrier `h(x) = r^2 - sum_d (x_d - c_d)^2` and closed-loop Lie derivative
// `L_f h(x) + alpha * h(x)` for affine closed-loop dynamics `x_dot = A_cl * (x - c) + drift`.
// Uses outward-rounded Krawczyk/mean-value form `h(x) in h(m) + grad(h)(X) . (X - m)` to tighten
// wrapping effect exponentially under subdivision!
pure fn cbf_eval_quad_box(b: const CbfBox&, center: const f64[:], radius_sq: f64,
                          a_cl: const f64[:], drift: const f64[:], alpha: f64) -> gfork_prism::Iv, gfork_prism::Iv {
    let dim = b.dim;
    let p = cbf_eval_centered_parts(b, center, radius_sq, a_cl, drift, alpha);
    var rem = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
    for k in 0..dim {
        rem = gfork_prism::iv_add(rem, gfork_prism::iv_mul(p.dp[k], p.dm[k]));
    }
    let phi_centered = gfork_prism::iv_add(p.phi_m, rem);
    // Also intersect with natural interval evaluation for maximum tightness.
    var phi_nat = gfork_prism::iv_mul_const(p.h_iv, alpha);
    for i in 0..dim {
        var fi = gfork_prism::Iv { lo: drift[i], hi: drift[i] };
        for j in 0..dim {
            fi = gfork_prism::iv_add(fi, gfork_prism::iv_mul_const(p.dx[j], a_cl[i * dim + j]));
        }
        let gi = gfork_prism::iv_mul_const(p.dx[i], -2.0);
        phi_nat = gfork_prism::iv_add(phi_nat, gfork_prism::iv_mul(gi, fi));
    }
    let best_lo = if phi_centered.lo > phi_nat.lo { phi_centered.lo } else { phi_nat.lo };
    let best_hi = if phi_centered.hi < phi_nat.hi { phi_centered.hi } else { phi_nat.hi };
    let phi_iv = if best_lo <= best_hi { gfork_prism::Iv { lo: best_lo, hi: best_hi } } else { phi_nat };
    return p.h_iv, phi_iv;
}

// Stage 54B (`54B-OPT-CBF-CALM`): Sound outward-rounded HC4Revise contractor for the safe-set
// constraint `h(x) = radius_sq - sum_d (x_d - center_d)^2 >= 0`.
// Never drops any point `x in b` satisfying `h(x) >= 0`!
// Returns `(nonempty, tightened)`: `nonempty == false` proves `h(x) < 0` on the ENTIRE box.
fn cbf_hc4_contract_safe_set(b: CbfBox&, center: const f64[:], radius_sq: f64) -> bool, bool {
    let dim = b.dim;
    if !cbf_box_valid(b) || center.len < dim || !gfork_prism::is_finite_f64(radius_sq) || !(radius_sq > 0.0) {
        return true, false;
    }
    var sq: gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8];
    for d in 0..dim {
        if !gfork_prism::is_finite_f64(center[d]) { return true, false; }
        let dx = gfork_prism::iv_sub(b.x[d], gfork_prism::Iv { lo: center[d], hi: center[d] });
        sq[d] = iv_sq(dx);
        if !gfork_prism::iv_valid(sq[d]) { return true, false; }
    }
    var tightened = false;
    for k in 0..dim {
        var other_lo: f64 = 0.0;
        for j in 0..dim {
            if j != k {
                other_lo = gfork_prism::add_dn(other_lo, sq[j].lo);
            }
        }
        if !gfork_prism::is_finite_f64(other_lo) { continue; }
        let rem_hi = gfork_prism::sub_up(radius_sq, other_lo);
        if !gfork_prism::is_finite_f64(rem_hi) { continue; }
        if rem_hi < 0.0 { return false, true; }
        let rad = sqrt_up(rem_hi);
        if !gfork_prism::is_finite_f64(rad) { continue; }
        let x_lo = gfork_prism::sub_dn(center[k], rad);
        let x_hi = gfork_prism::add_up(center[k], rad);
        if !gfork_prism::is_finite_f64(x_lo) || !gfork_prism::is_finite_f64(x_hi) || x_lo > x_hi {
            continue;
        }
        let nlo = if x_lo > b.x[k].lo { x_lo } else { b.x[k].lo };
        let nhi = if x_hi < b.x[k].hi { x_hi } else { b.x[k].hi };
        if nlo > nhi { return false, true; }
        if nlo > b.x[k].lo || nhi < b.x[k].hi {
            b.x[k].lo = nlo;
            b.x[k].hi = nhi;
            tightened = true;
            let dx_new = gfork_prism::iv_sub(b.x[k], gfork_prism::Iv { lo: center[k], hi: center[k] });
            let sq_new = iv_sq(dx_new);
            if gfork_prism::iv_valid(sq_new) { sq[k] = sq_new; }
        }
    }
    return true, tightened;
}

// Stage 54B (`54B-OPT-CBF-CALM`): Sound outward-rounded HC4Revise contractor for the unsafe-region
// inequality `phi(x) <= 0` using the centered mean-value enclosure `phi(m) + sum_k dp_k * (dx_k - m_k) <= 0`.
// Never drops any point `x in b` with `phi(x) <= 0`!
// Returns `(nonempty, tightened)`: `nonempty == false` proves `phi(x) > 0` on the ENTIRE box (certified safe!).
fn cbf_hc4_contract_unsafe_phi(b: CbfBox&, center: const f64[:], radius_sq: f64,
                               a_cl: const f64[:], drift: const f64[:], alpha: f64) -> bool, bool {
    let dim = b.dim;
    if !cbf_box_valid(b) || center.len < dim || drift.len < dim || a_cl.len < dim * dim {
        return true, false;
    }
    let p = cbf_eval_centered_parts(b, center, radius_sq, a_cl, drift, alpha);
    if !gfork_prism::iv_valid(p.phi_m) { return true, false; }
    var term: gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8];
    for j in 0..dim {
        term[j] = gfork_prism::iv_mul(p.dp[j], p.dm[j]);
        if !gfork_prism::iv_valid(p.dp[j]) || !gfork_prism::iv_valid(term[j]) { return true, false; }
    }
    var tightened = false;
    for k in 0..dim {
        var rest_lo = p.phi_m.lo;
        for j in 0..dim {
            if j != k {
                rest_lo = gfork_prism::add_dn(rest_lo, term[j].lo);
            }
        }
        if !gfork_prism::is_finite_f64(rest_lo) { continue; }
        let rhs = -rest_lo; // Exact negation in IEEE-754: `dp_k * (dx_k - m_k) <= rhs`
        if p.dp[k].lo > 0.0 {
            let dm_hi = if rhs >= 0.0 {
                gfork_prism::div_up(rhs, p.dp[k].lo)
            } else {
                -gfork_prism::div_dn(-rhs, p.dp[k].hi)
            };
            if !gfork_prism::is_finite_f64(dm_hi) { continue; }
            let dx_hi = gfork_prism::add_up(p.m[k], dm_hi);
            let x_hi = gfork_prism::add_up(center[k], dx_hi);
            if !gfork_prism::is_finite_f64(x_hi) { continue; }
            if x_hi < b.x[k].lo { return false, true; }
            if x_hi < b.x[k].hi {
                b.x[k].hi = x_hi;
                tightened = true;
            }
        } else if p.dp[k].hi < 0.0 {
            let pos_lo = -p.dp[k].hi;
            let pos_hi = -p.dp[k].lo;
            let dm_lo = if rhs >= 0.0 {
                -gfork_prism::div_up(rhs, pos_lo)
            } else {
                gfork_prism::div_dn(-rhs, pos_hi)
            };
            if !gfork_prism::is_finite_f64(dm_lo) { continue; }
            let dx_lo = gfork_prism::add_dn(p.m[k], dm_lo);
            let x_lo = gfork_prism::add_dn(center[k], dx_lo);
            if !gfork_prism::is_finite_f64(x_lo) { continue; }
            if x_lo > b.x[k].hi { return false, true; }
            if x_lo > b.x[k].lo {
                b.x[k].lo = x_lo;
                tightened = true;
            }
        }
    }
    return true, tightened;
}

// Branch-and-bound outward-rounded Interval-Krawczyk + HC4Revise CBF certifier.
// Certifies `forall x in domain: h(x) >= 0 ==> L_f h(x) + alpha * h(x) >= 0` (soundness: 0 false certs!).
fn cbf_certify_quadratic(domain: CbfBox, center: const f64[:], radius_sq: f64,
                         a_cl: const f64[:], drift: const f64[:], alpha: f64,
                         max_boxes: i64 = 2048, use_hc4: bool = true) -> CbfCert {
    var cert = CbfCert {};
    let dim = domain.dim;
    if !cbf_box_valid(domain) || center.len < dim || drift.len < dim || a_cl.len < dim * dim { return cert; }
    if !is_finite(radius_sq) || !(radius_sq > 0.0) || !is_finite(alpha) || !(alpha > 0.0) { return cert; }
    for i in 0..dim {
        if !is_finite(center[i]) || !is_finite(drift[i]) { return cert; }
        for j in 0..dim { if !is_finite(a_cl[i * dim + j]) { return cert; } }
    }
    let cap = clamp(max_boxes, 16, CBF_MAX_BOXES);
    var work: CbfBox[>..] = [];
    work.push(domain);
    var min_lo: f64 = 1e30;
    while work.len > 0 {
        if cert.boxes_checked >= cap {
            cert.certified = false;
            cert.min_margin_lo = min_lo;
            return cert;
        }
        var b = work.pop();
        cert.boxes_checked += 1;
        if use_hc4 {
            let ne_h, t_h = cbf_hc4_contract_safe_set(b, center, radius_sq);
            if t_h { cert.boxes_contracted += 1; }
            if !ne_h {
                cert.boxes_pruned += 1;
                continue;
            }
        }
        let h_iv, phi_iv = cbf_eval_quad_box(b, center, radius_sq, a_cl, drift, alpha);
        if !gfork_prism::iv_valid(h_iv) || !gfork_prism::iv_valid(phi_iv) {
            cert.certified = false;
            return cert;
        }
        // Outside safe set (`h(x) < 0` everywhere in box): vacuously safe -> prune!
        if h_iv.hi < 0.0 {
            cert.boxes_pruned += 1;
            continue;
        }
        // Strictly certified on this box (`phi(x) >= 0` everywhere in box): safe -> prune!
        if phi_iv.lo >= 0.0 {
            if phi_iv.lo < min_lo { min_lo = phi_iv.lo; }
            cert.boxes_pruned += 1;
            continue;
        }
        // Definite refutation: entire box is inside safe set (`h.lo >= 0`) AND `phi.hi < 0`!
        if h_iv.lo >= 0.0 && phi_iv.hi < 0.0 {
            cert.certified = false;
            cert.refuted = true;
            cert.min_margin_lo = phi_iv.hi;
            cert.cex_box = b;
            return cert;
        }
        // Also check midpoint point-refutation (`h(m) >= 0` and `phi(m) < 0`).
        var m_box = CbfBox { dim: dim, .. };
        for d in 0..dim {
            let mid = clamp(0.5 * b.x[d].lo + 0.5 * b.x[d].hi, b.x[d].lo, b.x[d].hi);
            m_box.x[d] = gfork_prism::Iv { lo: mid, hi: mid };
        }
        let hm_iv, phim_iv = cbf_eval_quad_box(m_box, center, radius_sq, a_cl, drift, alpha);
        if hm_iv.lo >= 0.0 && phim_iv.hi < 0.0 {
            cert.certified = false;
            cert.refuted = true;
            cert.min_margin_lo = phim_iv.hi;
            cert.cex_box = m_box;
            return cert;
        }
        // HC4Revise unsafe-region contraction (`phi(x) <= 0`) + follow-up safe-set pass before bisecting!
        if use_hc4 {
            let ne_p, t_p = cbf_hc4_contract_unsafe_phi(b, center, radius_sq, a_cl, drift, alpha);
            if t_p {
                cert.boxes_contracted += 1;
                // Discarded subregion is only proved `phi(x) > 0`, never higher -> cap `min_lo <= 0.0`!
                if 0.0 < min_lo { min_lo = 0.0; }
            }
            if !ne_p {
                cert.boxes_pruned += 1;
                continue;
            }
            if t_p {
                let ne_h2, _ = cbf_hc4_contract_safe_set(b, center, radius_sq);
                if !ne_h2 {
                    cert.boxes_pruned += 1;
                    continue;
                }
            }
        }
        // Bisect along widest dimension (fail closed if midpoint collapses due to ULP limit!).
        var split_d: i64 = 0;
        var max_w: f64 = -1.0;
        for d in 0..dim {
            let w = b.x[d].hi - b.x[d].lo;
            if w > max_w { max_w = w; split_d = d; }
        }
        let mid = 0.5 * b.x[split_d].lo + 0.5 * b.x[split_d].hi;
        if !(max_w > 1e-12) || !(mid > b.x[split_d].lo && mid < b.x[split_d].hi) || work.len + 2 > cap * 2 {
            cert.certified = false;
            cert.min_margin_lo = phi_iv.lo;
            return cert;
        }
        var b0 = b;
        var b1 = b;
        b0.x[split_d].hi = mid;
        b1.x[split_d].lo = mid;
        work.push(b0);
        work.push(b1);
    }
    cert.certified = true;
    cert.min_margin_lo = if min_lo < 1e29 { min_lo } else { 0.0 };
    return cert;
}
