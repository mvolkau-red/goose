// Exact Outward-Rounded IMDP Simplex Inner Optimizer & Conformal Empirical Intervals
// (`packages/gfork_prism/imdp.goose`).
// Computes certified lower/upper bounds on min_p / max_p sum_j p_j * v_j over the feasible
// simplex { p : lo_j <= p_j <= hi_j, sum_j p_j = 1 } in O(k log k) using portable ADR-0058
// fl_next_down / fl_next_up arithmetic (zero `fesetround`).
namespace gfork_prism;

import std, math, interval, mdp;

fn sift_down_choice(m: const MdpGraph&, e0: i64, start: i64, limit: i64,
                    vals: const f64[:], desc: bool, order: i64[>..]&) {
    var root = start;
    while root * 2 + 1 < limit {
        var child = root * 2 + 1;
        if child + 1 < limit {
            let vl = vals[m.e_dst[e0 + order[child]]];
            let vr = vals[m.e_dst[e0 + order[child + 1]]];
            if (if desc { vr < vl } else { vr > vl }) { child += 1; }
        }
        let vr = vals[m.e_dst[e0 + order[root]]];
        let vc = vals[m.e_dst[e0 + order[child]]];
        if !(if desc { vc < vr } else { vc > vr }) { break; }
        let tmp = order[root];
        order[root] = order[child];
        order[child] = tmp;
        root = child;
    }
}

// Sorts choice-edge indices `order[0..k)` by `vals[dst]` (ascending if !desc, descending if desc).
fn sort_choice_indices(m: const MdpGraph&, e0: i64, k: i64,
                       vals: const f64[:], desc: bool, order: i64[>..]&) {
    order.clear();
    for i in 0..k { order.push(i); }
    if k <= 1 { return; }
    if k <= 32 {
        for i in 1..k {
            let key = order[i];
            let kv = vals[m.e_dst[e0 + key]];
            var j = i - 1;
            while j >= 0 {
                let jv = vals[m.e_dst[e0 + order[j]]];
                if !(if desc { jv < kv } else { jv > kv }) { break; }
                order[j + 1] = order[j];
                j -= 1;
            }
            order[j + 1] = key;
        }
        return;
    }
    var start = (k / 2) - 1;
    while start >= 0 {
        sift_down_choice(m, e0, start, k, vals, desc, order);
        start -= 1;
    }
    var end = k - 1;
    while end > 0 {
        let tmp = order[end];
        order[end] = order[0];
        order[0] = tmp;
        sift_down_choice(m, e0, 0, end, vals, desc, order);
        end -= 1;
    }
}

// Stage 50A-2 (`CP-186c` + `CP-191`): Pure stack-only `k <= 32` IMDP Bellman evaluator (`0` heap scratch,
// 100% `par simd for`-eligible with native `codegen_spmd.h` `gs_f64_to_bits` outward-rounding lowering!).
pure fn imdp_choice_eval_stack32(c_off: const i64[:], e_dst: const u32[:],
                                 e_prob_lo: const f64[:], e_prob_hi: const f64[:],
                                 is_exact: bool, c: i64, vals: const f64[:],
                                 want_max_nature: bool, round_up: bool) -> f64 {
    let e0 = c_off[c];
    let e1 = c_off[c + 1];
    let k = e1 - e0;
    if k <= 0 { return if round_up { 1.0 } else { 0.0 }; }
    if k == 1 { return clamp01(vals[e_dst[e0]]); }
    if k == 2 {
        let v0 = vals[e_dst[e0]];
        let v1 = vals[e_dst[e0 + 1]];
        if v0 == v1 { return clamp01(v0); }
        let pick0 = if want_max_nature { v0 >= v1 } else { v0 <= v1 };
        let ea = if pick0 { e0 } else { e0 + 1 };
        let eb = if pick0 { e0 + 1 } else { e0 };
        let va = if pick0 { v0 } else { v1 };
        let vb = if pick0 { v1 } else { v0 };
        let p_a_hi = min(1.0, min(e_prob_hi[ea], max(0.0, sub_up(1.0, e_prob_lo[eb]))));
        let p_a_lo = max(0.0, min(e_prob_hi[ea], max(0.0, sub_dn(1.0, e_prob_lo[eb]))));
        if want_max_nature {
            let dv_up = max(0.0, sub_up(va, vb));
            let dv_dn = max(0.0, sub_dn(va, vb));
            return clamp01(if round_up { add_up(vb, mul_up(p_a_hi, dv_up)) }
                           else { add_dn(vb, mul_dn(p_a_lo, dv_dn)) });
        } else {
            let dv_up = max(0.0, sub_up(vb, va));
            let dv_dn = max(0.0, sub_dn(vb, va));
            return clamp01(if round_up { sub_up(vb, mul_dn(p_a_lo, dv_dn)) }
                           else { sub_dn(vb, mul_up(p_a_hi, dv_up)) });
        }
    }
    var all_eq = is_exact;
    if !all_eq {
        all_eq = true;
        for e in e0..e1 {
            if e_prob_lo[e] != e_prob_hi[e] { all_eq = false; break; }
        }
    }
    if all_eq {
        var acc: f64 = 0.0;
        if round_up {
            for e in e0..e1 { acc = add_up(acc, mul_up(e_prob_hi[e], vals[e_dst[e]])); }
        } else {
            for e in e0..e1 { acc = add_dn(acc, mul_dn(e_prob_lo[e], vals[e_dst[e]])); }
        }
        return clamp01(acc);
    }
    var order: i64[32] = [0; 32];
    let lim = if k <= 32 { k } else { 32 };
    for i in 0..lim { order[i] = i; }
    for i in 1..lim {
        let key = order[i];
        let kv = vals[e_dst[e0 + key]];
        var j = i - 1;
        while j >= 0 {
            let jv = vals[e_dst[e0 + order[j]]];
            if !(if want_max_nature { jv < kv } else { jv > kv }) { break; }
            order[j + 1] = order[j];
            j -= 1;
        }
        order[j + 1] = key;
    }
    let over_slack = (want_max_nature && round_up) || (!want_max_nature && !round_up);
    var sum_lo: f64 = 0.0;
    if over_slack {
        for i in 0..lim { sum_lo = add_dn(sum_lo, e_prob_lo[e0 + i]); }
    } else {
        for i in 0..lim { sum_lo = add_up(sum_lo, e_prob_lo[e0 + i]); }
    }
    var rem: f64 = if over_slack { max(0.0, sub_up(1.0, sum_lo)) } else { max(0.0, sub_dn(1.0, sum_lo)) };
    var acc: f64 = 0.0;
    var alloc: f64 = 0.0;
    for pos in 0..lim {
        let e = e0 + order[pos];
        let lo_e = e_prob_lo[e];
        let hi_e = e_prob_hi[e];
        let cap_e = if over_slack { max(0.0, sub_up(hi_e, lo_e)) } else { max(0.0, sub_dn(hi_e, lo_e)) };
        let take = if rem < cap_e { rem } else { cap_e };
        if over_slack { rem = max(0.0, sub_up(rem, take)); } else { rem = max(0.0, sub_dn(rem, take)); }
        let v_e = vals[e_dst[e]];
        if round_up {
            let p_up = max(0.0, add_up(lo_e, take));
            acc = add_up(acc, mul_up(p_up, v_e));
            if !want_max_nature { alloc = add_dn(alloc, max(0.0, add_dn(lo_e, take))); }
        } else {
            let p_dn = max(0.0, add_dn(lo_e, take));
            acc = add_dn(acc, mul_dn(p_dn, v_e));
            if !want_max_nature { alloc = add_up(alloc, max(0.0, add_up(lo_e, take))); }
        }
    }
    if !want_max_nature {
        let v_worst = vals[e_dst[e0 + order[lim - 1]]];
        if round_up && alloc < 1.0 { acc = add_up(acc, mul_up(sub_up(1.0, alloc), v_worst)); }
        else if !round_up && alloc > 1.0 { acc = sub_dn(acc, mul_up(sub_up(alloc, 1.0), v_worst)); }
    }
    return clamp01(acc);
}

// Certified Bellman evaluation of choice `c` over successor vector `vals` in [0, 1]:
//   - `want_max_nature`: false -> min_p E_p[vals]; true -> max_p E_p[vals]
//   - `round_up`: false -> provable LOWER bound on exact optimum; true -> provable UPPER bound
fn imdp_choice_eval(m: const MdpGraph&, c: i64, vals: const f64[:],
                    want_max_nature: bool, round_up: bool, scratch: i64[>..]&) -> f64 {
    let k = m.c_off[c + 1] - m.c_off[c];
    if k <= 32 {
        return imdp_choice_eval_stack32(m.c_off[..], m.e_dst[..], m.e_prob_lo[..], m.e_prob_hi[..],
                                        m.is_exact, c, vals, want_max_nature, round_up);
    }
    let e0 = m.c_off[c];
    let e1 = m.c_off[c + 1];
    if k <= 0 { return if round_up { 1.0 } else { 0.0 }; }
    if k == 1 {
        return clamp01(vals[m.e_dst[e0]]);
    }

    // Stage 44B (`CP-134`): Closed-form `k == 2` IMDP fast path (0 sort, 0 scratch, exact outward rounding!).
    if k == 2 {
        let v0 = vals[m.e_dst[e0]];
        let v1 = vals[m.e_dst[e0 + 1]];
        if v0 == v1 { return clamp01(v0); }
        let pick0 = if want_max_nature { v0 >= v1 } else { v0 <= v1 };
        let ea = if pick0 { e0 } else { e0 + 1 };
        let eb = if pick0 { e0 + 1 } else { e0 };
        let va = if pick0 { v0 } else { v1 };
        let vb = if pick0 { v1 } else { v0 };
        let p_a_hi = min(1.0, min(m.e_prob_hi[ea], max(0.0, sub_up(1.0, m.e_prob_lo[eb]))));
        let p_a_lo = max(0.0, min(m.e_prob_hi[ea], max(0.0, sub_dn(1.0, m.e_prob_lo[eb]))));
        if want_max_nature {
            let dv_up = max(0.0, sub_up(va, vb));
            let dv_dn = max(0.0, sub_dn(va, vb));
            return clamp01(if round_up {
                add_up(vb, mul_up(p_a_hi, dv_up))
            } else {
                add_dn(vb, mul_dn(p_a_lo, dv_dn))
            });
        } else {
            let dv_up = max(0.0, sub_up(vb, va));
            let dv_dn = max(0.0, sub_dn(vb, va));
            return clamp01(if round_up {
                sub_up(vb, mul_dn(p_a_lo, dv_dn))
            } else {
                sub_dn(vb, mul_up(p_a_hi, dv_up))
            });
        }
    }

    // Fast path for exact MDP / DTMC choices (e_prob_lo == e_prob_hi on every edge).
    var all_eq = m.is_exact;
    if !all_eq {
        all_eq = true;
        for e in e0..e1 {
            if m.e_prob_lo[e] != m.e_prob_hi[e] { all_eq = false; break; }
        }
    }
    if all_eq {
        var acc: f64 = 0.0;
        if round_up {
            for e in e0..e1 {
                acc = add_up(acc, mul_up(m.e_prob_hi[e], vals[m.e_dst[e]]));
            }
        } else {
            for e in e0..e1 {
                acc = add_dn(acc, mul_dn(m.e_prob_lo[e], vals[m.e_dst[e]]));
            }
        }
        return clamp01(acc);
    }

    // General IMDP simplex extreme:
    //   min_p: sort ascending  (desc = false); greedy fills smallest v first
    //   max_p: sort descending (desc = true);  greedy fills largest  v first
    sort_choice_indices(m, e0, k, vals, want_max_nature, scratch);

    // Sound Abel summation-by-parts slack direction:
    //   over_slack=true  (max_p upper OR min_p lower): rem starts >= exact, shrinks via sub_up
    //   over_slack=false (max_p lower OR min_p upper): rem starts <= exact, shrinks via sub_dn
    let over_slack = (want_max_nature && round_up) || (!want_max_nature && !round_up);
    var sum_lo: f64 = 0.0;
    if over_slack {
        for i in 0..k { sum_lo = add_dn(sum_lo, m.e_prob_lo[e0 + i]); }
    } else {
        for i in 0..k { sum_lo = add_up(sum_lo, m.e_prob_lo[e0 + i]); }
    }
    var rem: f64 = if over_slack {
        max(0.0, sub_up(1.0, sum_lo))
    } else {
        max(0.0, sub_dn(1.0, sum_lo))
    };

    var acc: f64 = 0.0;
    var alloc: f64 = 0.0; // min_p boundary tracker: alloc_dn if round_up, alloc_up if !round_up
    for pos in 0..k {
        let e = e0 + scratch[pos];
        let lo_e = m.e_prob_lo[e];
        let hi_e = m.e_prob_hi[e];
        let cap_e = if over_slack {
            max(0.0, sub_up(hi_e, lo_e))
        } else {
            max(0.0, sub_dn(hi_e, lo_e))
        };
        let take = if rem < cap_e { rem } else { cap_e };
        if over_slack {
            rem = max(0.0, sub_up(rem, take));
        } else {
            rem = max(0.0, sub_dn(rem, take));
        }
        let v_e = vals[m.e_dst[e]];
        if round_up {
            let p_up = max(0.0, add_up(lo_e, take));
            acc = add_up(acc, mul_up(p_up, v_e));
            if !want_max_nature {
                let p_dn = max(0.0, add_dn(lo_e, take));
                alloc = add_dn(alloc, p_dn);
            }
        } else {
            let p_dn = max(0.0, add_dn(lo_e, take));
            acc = add_dn(acc, mul_dn(p_dn, v_e));
            if !want_max_nature {
                let p_up = max(0.0, add_up(lo_e, take));
                alloc = add_up(alloc, p_up);
            }
        }
    }

    // Exact Abel boundary closure for min_p (!want_max_nature):
    //   - round_up:  if under-allocated (alloc_dn < 1), assign residual mass to largest v_{k-1}
    //   - !round_up: if over-allocated (alloc_up > 1), subtract excess mass * largest v_{k-1}
    if !want_max_nature {
        let v_worst = vals[m.e_dst[e0 + scratch[k - 1]]];
        if round_up && alloc < 1.0 {
            acc = add_up(acc, mul_up(sub_up(1.0, alloc), v_worst));
        } else if !round_up && alloc > 1.0 {
            acc = sub_dn(acc, mul_up(sub_up(alloc, 1.0), v_worst));
        }
    }
    return clamp01(acc);
}

// Finite-sample distribution-free Conformal / Hoeffding confidence interval for an empirical
// Bernoulli transition probability `k_hits / n_trials` at confidence `1 - alpha` (alpha in (0, 1)).
// Guaranteed valid for every n >= 1 with outward rounding via `fl_next_up`/`fl_next_down`.
pure fn conformal_prob_interval(k_hits: i64, n_trials: i64, alpha: f64) -> ProbInterval {
    if n_trials <= 0 || k_hits < 0 || k_hits > n_trials ||
       !is_finite_f64(alpha) || alpha <= 0.0 || alpha >= 1.0 {
        return ProbInterval { lo: 0.0, hi: 1.0 };
    }
    let exact_int_max: i64 = 9007199254740992; // 2^53: exact f64 integer range
    let nf = n_trials as f64;
    let kf = k_hits as f64;
    let nf_dn = if n_trials > exact_int_max { fl_next_down(nf) } else { nf };
    let nf_up = if n_trials > exact_int_max { fl_next_up(nf) } else { nf };
    let kf_dn = if k_hits > exact_int_max { fl_next_down(kf) } else { kf };
    let kf_up = if k_hits > exact_int_max { fl_next_up(kf) } else { kf };

    let p_lo_hat = div_dn(kf_dn, nf_up);
    let p_hi_hat = div_up(kf_up, nf_dn);
    // Outward-rounded Hoeffding radius r = sqrt(ln(2 / alpha) / (2 * n)); 2 ULPs on libm log.
    let ratio_up = div_up(2.0, alpha);
    if !is_finite_f64(ratio_up) { return ProbInterval { lo: 0.0, hi: 1.0 }; }
    let log_raw = log(ratio_up);
    if !is_finite_f64(log_raw) { return ProbInterval { lo: 0.0, hi: 1.0 }; }
    let log_up = fl_next_up(fl_next_up(log_raw));
    let arg_up = div_up(log_up, mul_dn(2.0, nf_dn));
    if !is_finite_f64(arg_up) { return ProbInterval { lo: 0.0, hi: 1.0 }; }
    let rad_up = fl_next_up(sqrt(if arg_up < 0.0 { 0.0 } else { arg_up }));
    let lo = clamp01(sub_dn(p_lo_hat, rad_up));
    let hi = clamp01(add_up(p_hi_hat, rad_up));
    return ProbInterval { lo: lo, hi: if hi < lo { lo } else { hi } };
}

// Appends an empirical IMDP choice calibrated from finite-sample transition counts `counts[0..k)`
// via Bonferroni-split Conformal/Hoeffding intervals (`alpha_k = div_dn(alpha, k)`).
// Guaranteed simplex-feasible (`sum(lo) <= 1 <= sum(hi)`) because empirical `counts[j]/n` lies in every interval!
fn mdp_add_choice_empirical(m: MdpGraph&, act_id: i32, dsts: const u32[:],
                            counts: const i64[:], alpha: f64) -> bool {
    let k = dsts.len;
    if k <= 0 || counts.len != k || !is_finite_f64(alpha) || alpha <= 0.0 || alpha >= 1.0 {
        return false;
    }
    var n: i64 = 0;
    let exact_int_max: i64 = 9007199254740992;
    for j in 0..k {
        if counts[j] < 0 || counts[j] > exact_int_max - n { return false; }
        n += counts[j];
    }
    if n <= 0 { return false; }
    let alpha_k = div_dn(alpha, k);
    var lo: f64[>..] = [];
    var hi: f64[>..] = [];
    for j in 0..k {
        let iv = conformal_prob_interval(counts[j], n, alpha_k);
        lo.push(iv.lo);
        hi.push(iv.hi);
    }
    mdp_add_choice_imdp(m, act_id, dsts, lo[..], hi[..]);
    return true;
}

// Recalibrates an existing choice `c`'s `[e_prob_lo, e_prob_hi]` intervals in-place from new VOPR/shadow counts.
fn imdp_recalibrate_choice(m: MdpGraph&, c: i64, counts: const i64[:], alpha: f64) -> bool {
    if c < 0 || c >= m.c_act.len || !is_finite_f64(alpha) || alpha <= 0.0 || alpha >= 1.0 {
        return false;
    }
    let e0 = m.c_off[c];
    let e1 = m.c_off[c + 1];
    let k = e1 - e0;
    if k <= 0 || counts.len != k { return false; }
    var n: i64 = 0;
    let exact_int_max: i64 = 9007199254740992;
    for j in 0..k {
        if counts[j] < 0 || counts[j] > exact_int_max - n { return false; }
        n += counts[j];
    }
    if n <= 0 { return false; }
    let alpha_k = div_dn(alpha, k);
    for j in 0..k {
        let iv = conformal_prob_interval(counts[j], n, alpha_k);
        m.e_prob_lo[e0 + j] = iv.lo;
        m.e_prob_hi[e0 + j] = iv.hi;
        if iv.lo != iv.hi { m.is_exact = false; }
    }
    return true;
}

// ============================================================================
// Phase 48B: Conformal Multi-Tenant p99.9 SLA Isolation Receipts (IMDP)
// ============================================================================
// Feeds per-tenant latency histograms (`lat_ns`) into a 2-state empirical IMDP
// (`Init -> {WithinSlo, BreachSlo}`) calibrated via `mdp_add_choice_empirical`
// and solved with outward-rounded `imdp_choice_eval(want_max_nature=true, round_up=true)`.
// Proves with finite-sample distribution-free confidence `1 - alpha` that a 100x
// noisy-neighbor storm cannot push a victim tenant's breach probability above `max_breach_prob`.

struct TenantSlaReceipt {
    tenant_id:       u64  = 0,
    n_samples:       i64  = 0,
    n_breaches:      i64  = 0,
    slo_ns:          i64  = 0,
    p50_ns:          i64  = 0,
    p99_ns:          i64  = 0,
    p999_ns:         i64  = 0,
    max_ns:          i64  = 0,
    alpha:           f64  = 0.01,
    breach_prob_lo:  f64  = 0.0,
    breach_prob_hi:  f64  = 1.0,
    max_breach_prob: f64  = 0.05,
    slo_certified:   bool = false,
}

fn sort_i64_asc(a: i64[:]) {
    let n = a.len;
    if n <= 1 { return; }
    // Heapsort (O(n log n) worst-case, 0 recursion, 0 allocs).
    var start = (n / 2) - 1;
    while start >= 0 {
        var root = start;
        while root * 2 + 1 < n {
            var ch = root * 2 + 1;
            if ch + 1 < n && a[ch + 1] > a[ch] { ch += 1; }
            if a[root] >= a[ch] { break; }
            let t = a[root]; a[root] = a[ch]; a[ch] = t;
            root = ch;
        }
        start -= 1;
    }
    var end = n - 1;
    while end > 0 {
        let t = a[end]; a[end] = a[0]; a[0] = t;
        var root: i64 = 0;
        while root * 2 + 1 < end {
            var ch = root * 2 + 1;
            if ch + 1 < end && a[ch + 1] > a[ch] { ch += 1; }
            if a[root] >= a[ch] { break; }
            let u = a[root]; a[root] = a[ch]; a[ch] = u;
            root = ch;
        }
        end -= 1;
    }
}

pure fn quantile_sorted_i64(sorted: const i64[:], num: i64, den: i64) -> i64 {
    if sorted.len == 0 || den <= 0 { return 0; }
    let idx = ((sorted.len * num + den - 1) / den) - 1;
    if idx < 0 { return sorted[0]; }
    if idx >= sorted.len { return sorted[sorted.len - 1]; }
    return sorted[idx];
}

fn certify_tenant_sla_imdp(tenant_id: u64, lat_ns: const i64[:], slo_ns: i64,
                           alpha: f64 = 0.01, max_breach_prob: f64 = 0.05) -> TenantSlaReceipt {
    var rec = TenantSlaReceipt { tenant_id: tenant_id, .. };
    let n = lat_ns.len;
    if n <= 0 || slo_ns <= 0 || !is_finite_f64(alpha) || alpha <= 0.0 || alpha >= 1.0 ||
       !is_finite_f64(max_breach_prob) || max_breach_prob < 0.0 || max_breach_prob > 1.0 {
        return rec;
    }
    rec.slo_ns = slo_ns;
    rec.alpha = alpha;
    rec.max_breach_prob = max_breach_prob;
    var sorted: i64[>..] = [];
    sorted.resize(n, 0);
    var breaches: i64 = 0;
    for i in 0..n {
        let v = lat_ns[i];
        if v < 0 { return rec; }
        sorted[i] = v;
        if v > slo_ns { breaches += 1; }
    }
    sort_i64_asc(sorted[..]);
    rec.n_samples = n;
    rec.n_breaches = breaches;
    rec.p50_ns = quantile_sorted_i64(sorted[..], 50, 100);
    rec.p99_ns = quantile_sorted_i64(sorted[..], 99, 100);
    rec.p999_ns = quantile_sorted_i64(sorted[..], 999, 1000);
    rec.max_ns = sorted[n - 1];

    // Build 3-state empirical IMDP: state 0 = Request, state 1 = WithinSlo (val=0), state 2 = BreachSlo (val=1).
    var m = MdpGraph {};
    mdp_reset(m, 3, 1);
    mdp_begin_state(m);
    let dsts: u32[2] = [1, 2];
    let counts: i64[2] = [n - breaches, breaches];
    if !mdp_add_choice_empirical(m, 0, dsts[..], counts[..], alpha) { return rec; }
    mdp_begin_state(m);
    mdp_begin_state(m);
    mdp_finalize(m);

    let vals: f64[3] = [0.0, 0.0, 1.0];
    var scratch: i64[>..] = [];
    rec.breach_prob_lo = imdp_choice_eval(m, 0, vals[..], false, false, scratch);
    rec.breach_prob_hi = imdp_choice_eval(m, 0, vals[..], true, true, scratch);
    rec.slo_certified = rec.p999_ns <= slo_ns && rec.breach_prob_hi <= max_breach_prob;
    return rec;
}

fn format_tenant_sla_receipt_json(r: const TenantSlaReceipt&, out: u8[>..]&) {
    out.clear();
    format(out, "{\"schema\":\"gfork.tenant_sla.v1\",\"tenant_id\":", r.tenant_id,
           ",\"n_samples\":", r.n_samples,
           ",\"n_breaches\":", r.n_breaches,
           ",\"slo_ns\":", r.slo_ns,
           ",\"p50_ns\":", r.p50_ns,
           ",\"p99_ns\":", r.p99_ns,
           ",\"p999_ns\":", r.p999_ns,
           ",\"max_ns\":", r.max_ns,
           ",\"breach_prob_lo\":", r.breach_prob_lo,
           ",\"breach_prob_hi\":", r.breach_prob_hi,
           ",\"max_breach_prob\":", r.max_breach_prob,
           ",\"slo_certified\":", if r.slo_certified { "true" } else { "false" }, "}");
}
