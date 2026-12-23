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
    certified:       bool   = false,
    refuted:         bool   = false,
    boxes_checked:   i64    = 0,
    boxes_pruned:    i64    = 0,
    min_margin_lo:   f64    = 0.0,
    cex_box:         CbfBox = CbfBox {},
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

pure fn cbf_box_valid(b: const CbfBox&) -> bool {
    if b.dim <= 0 || b.dim > CBF_MAX_DIM { return false; }
    for d in 0..b.dim {
        if !gfork_prism::iv_valid(b.x[d]) { return false; }
    }
    return true;
}

// Evaluates quadratic barrier `h(x) = r^2 - sum_d (x_d - c_d)^2` and closed-loop Lie derivative
// `L_f h(x) + alpha * h(x)` for affine closed-loop dynamics `x_dot = A_cl * (x - c) + drift`.
// Uses outward-rounded Krawczyk/mean-value form `h(x) in h(m) + grad(h)(X) . (X - m)` to tighten
// wrapping effect exponentially under subdivision!
pure fn cbf_eval_quad_box(b: const CbfBox&, center: const f64[:], radius_sq: f64,
                          a_cl: const f64[:], drift: const f64[:], alpha: f64) -> gfork_prism::Iv, gfork_prism::Iv {
    let dim = b.dim;
    var h_iv = gfork_prism::Iv { lo: radius_sq, hi: radius_sq };
    var dx: gfork_prism::Iv[8] = [gfork_prism::Iv {}; 8];
    for d in 0..dim {
        let cd = gfork_prism::Iv { lo: center[d], hi: center[d] };
        dx[d] = gfork_prism::iv_sub(b.x[d], cd);
        h_iv = gfork_prism::iv_sub(h_iv, iv_sq(dx[d]));
    }
    // `grad h(x)_i = -2 * dx_i`; `x_dot_i = sum_j a_cl[i*dim + j] * dx_j + drift_i`.
    // Mean-value / centered evaluation of `cbf_cond(x) = sum_i (-2 * dx_i * x_dot_i) + alpha * h(x)`:
    var m: f64[8] = [0.0; 8];
    for d in 0..dim {
        m[d] = 0.5 * dx[d].lo + 0.5 * dx[d].hi;
    }
    // Evaluate `phi(m)` outward-rounded at box midpoint `m` + interval gradient enclosure `J_phi(X) . (X - m)`.
    var h_m = gfork_prism::Iv { lo: radius_sq, hi: radius_sq };
    for d in 0..dim {
        let md = gfork_prism::Iv { lo: m[d], hi: m[d] };
        h_m = gfork_prism::iv_sub(h_m, iv_sq(md));
    }
    var phi_m = gfork_prism::iv_mul_const(h_m, alpha);
    for i in 0..dim {
        var f_mi = gfork_prism::Iv { lo: drift[i], hi: drift[i] };
        for j in 0..dim {
            let term = gfork_prism::iv_mul_const(gfork_prism::Iv { lo: m[j], hi: m[j] }, a_cl[i * dim + j]);
            f_mi = gfork_prism::iv_add(f_mi, term);
        }
        let g_mi = gfork_prism::iv_mul_const(gfork_prism::Iv { lo: m[i], hi: m[i] }, -2.0);
        phi_m = gfork_prism::iv_add(phi_m, gfork_prism::iv_mul(g_mi, f_mi));
    }
    // Exact interval partial derivative `d(phi)/d(dx_k) = -2 * alpha * dx_k - 2 * drift_k - 2 * sum_j (A_kj + A_jk) * dx_j`.
    var rem = gfork_prism::Iv { lo: 0.0, hi: 0.0 };
    for k in 0..dim {
        var dp_k = gfork_prism::iv_mul_const(dx[k], -2.0 * alpha);
        dp_k = gfork_prism::iv_add(dp_k, gfork_prism::Iv { lo: gfork_prism::mul_dn(-2.0, drift[k]),
                                                            hi: gfork_prism::mul_up(-2.0, drift[k]) });
        for j in 0..dim {
            let sym_a = gfork_prism::add_up(a_cl[k * dim + j], a_cl[j * dim + k]);
            let sym_dn = gfork_prism::add_dn(a_cl[k * dim + j], a_cl[j * dim + k]);
            let sym_iv = gfork_prism::Iv { lo: gfork_prism::mul_dn(-2.0, sym_a),
                                           hi: gfork_prism::mul_up(-2.0, sym_dn) };
            dp_k = gfork_prism::iv_add(dp_k, gfork_prism::iv_mul(sym_iv, dx[j]));
        }
        let dm_k = gfork_prism::Iv {
            lo: gfork_prism::sub_dn(dx[k].lo, m[k]),
            hi: gfork_prism::sub_up(dx[k].hi, m[k]),
        };
        rem = gfork_prism::iv_add(rem, gfork_prism::iv_mul(dp_k, dm_k));
    }
    let phi_centered = gfork_prism::iv_add(phi_m, rem);
    // Also intersect with natural interval evaluation for maximum tightness.
    var phi_nat = gfork_prism::iv_mul_const(h_iv, alpha);
    for i in 0..dim {
        var fi = gfork_prism::Iv { lo: drift[i], hi: drift[i] };
        for j in 0..dim {
            fi = gfork_prism::iv_add(fi, gfork_prism::iv_mul_const(dx[j], a_cl[i * dim + j]));
        }
        let gi = gfork_prism::iv_mul_const(dx[i], -2.0);
        phi_nat = gfork_prism::iv_add(phi_nat, gfork_prism::iv_mul(gi, fi));
    }
    let best_lo = if phi_centered.lo > phi_nat.lo { phi_centered.lo } else { phi_nat.lo };
    let best_hi = if phi_centered.hi < phi_nat.hi { phi_centered.hi } else { phi_nat.hi };
    let phi_iv = if best_lo <= best_hi { gfork_prism::Iv { lo: best_lo, hi: best_hi } } else { phi_nat };
    return h_iv, phi_iv;
}

// Branch-and-bound outward-rounded Interval-Krawczyk CBF certifier.
// Certifies `forall x in domain: h(x) >= 0 ==> L_f h(x) + alpha * h(x) >= 0` (soundness: 0 false certs!).
fn cbf_certify_quadratic(domain: CbfBox, center: const f64[:], radius_sq: f64,
                         a_cl: const f64[:], drift: const f64[:], alpha: f64,
                         max_boxes: i64 = 2048) -> CbfCert {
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
        let b = work.pop();
        cert.boxes_checked += 1;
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
            let mid = 0.5 * b.x[d].lo + 0.5 * b.x[d].hi;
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
