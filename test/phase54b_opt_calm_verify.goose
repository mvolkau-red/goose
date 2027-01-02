// Stage 54B (`54B-OPT-CBF-CALM`) Gate Verification (`0` C++, `0` new `stdlib/` files):
//   1. Sound outward-rounded HC4Revise CBF contractor (`cbf.goose`): enclosure preservation,
//      box-count reduction, unsafe-pocket refutation (no false pruning!), & fail-closed guards.
//   2. True O(N log N) Pareto front ranking (`m=1,2,3,4`), `pareto_front_0`, `pareto_crowding_distance`,
//      & O(N log N) sweep-line exact 3D HV (`superopt_core.goose`): 100% brute-force parity + NaN fail-closed.
//   3. AI Director (`DirectorPacer`) sawtooth controller & stall-triggered CLP linear contractor seeding
//      (`falsify.goose`): plateau escape, enclosure preservation, & inconsistent-constraint fail-closed.
//   4. Go-Explore cell-keyed archive (`FrontierSlot` POD alignment) + GGPO lockstep rollback causal-necessity
//      shrink (`vopr_multiverse.goose`): trap-basin immunity & exact 1-minimal causal fault extraction.
//   5. Static CALM monotonicity & `EscrowCounter` auto-classifier (`gfork_crdt.goose` + `flow.goose`):
//      monotone VSR elision, fail-closed rejection of ALL non-monotone ops (Delete/Overwrite/Reset/
//      NegatedRead/UniqueCheck/ThresholdBranch/ExternalEffect), Escrow routing, & compile-time `#calm` ban!
import std, math, os, proc, sim, storage_sim, gfork_prism, gfork_opt, gfork_crdt, gfork_core, gfork_kv, gfork_stream, gfork_cluster.flow;

#calm
struct ValidCalmCounter {
    hits: gfork_crdt::GCounter = gfork_crdt::GCounter {},
}

#calm_escrow
struct ValidCalmEscrow {
    stock: gfork_crdt::EscrowCounter = gfork_crdt::EscrowCounter {},
}

#check #run gfork_crdt::verify_calm_annotated_structs();

// Independent brute-force O(N^2) Pareto rank oracle for exact parity verification.
fn ref_pareto_rank_o_n2(objs: const f64[:], n: i64, m: i64, ranks_out: i64[>..]&) {
    ranks_out.clear();
    ranks_out.resize(n, 0);
    var rem: bool[>..] = [];
    rem.resize(n, true);
    var assigned: i64 = 0;
    var cur_rank: i64 = 0;
    while assigned < n {
        var front: i64[>..] = [];
        for i in 0..n {
            if !rem[i] { continue; }
            var dom = false;
            for j in 0..n {
                if i == j || !rem[j] { continue; }
                var all_le = true;
                var any_lt = false;
                for d in 0..m {
                    let vj = objs[j * m + d];
                    let vi = objs[i * m + d];
                    if vj > vi { all_le = false; break; }
                    if vj < vi { any_lt = true; }
                }
                if all_le && any_lt { dom = true; break; }
            }
            if !dom { front.push(i); }
        }
        if front.len == 0 { break; }
        for idx in front {
            ranks_out[idx] = cur_rank;
            rem[idx] = false;
            assigned += 1;
        }
        cur_rank += 1;
    }
}

// Independent brute-force z-slice exact 3D HV oracle for exact parity verification.
fn ref_pareto_hv_3d(y0: const f64[:], y1: const f64[:], y2: const f64[:],
                    r0: f64, r1: f64, r2: f64) -> f64 {
    let n = min(y0.len, min(y1.len, y2.len));
    var zs: f64[>..] = [];
    for i in 0..n {
        if is_finite(y0[i]) && is_finite(y1[i]) && is_finite(y2[i]) &&
           y0[i] < r0 && y1[i] < r1 && y2[i] < r2 {
            zs.push(y2[i]);
        }
    }
    if zs.len == 0 { return 0.0; }
    zs.push(r2);
    sort(zs[..]) { a, b => a < b };
    var hv: f64 = 0.0;
    var ax: f64[>..] = [];
    var ay: f64[>..] = [];
    for k in 0..(zs.len - 1) {
        let dz = zs[k + 1] - zs[k];
        if dz <= 1e-15 { continue; }
        ax.clear();
        ay.clear();
        for i in 0..n {
            if is_finite(y0[i]) && is_finite(y1[i]) && is_finite(y2[i]) &&
               y0[i] < r0 && y1[i] < r1 && y2[i] <= zs[k] + 1e-15 {
                ax.push(y0[i]);
                ay.push(y1[i]);
            }
        }
        if ax.len > 0 {
            hv += dz * gfork_opt::pareto_hv_2d(ax[..], ay[..], r0, r1);
        }
    }
    return hv;
}

pure fn eval_quad_point(x: const f64[:], dim: i64, center: const f64[:], radius_sq: f64,
                        a_cl: const f64[:], drift: const f64[:], alpha: f64) -> f64, f64 {
    var dx: f64[8] = [0.0; 8];
    var h = radius_sq;
    for d in 0..dim {
        dx[d] = x[d] - center[d];
        h -= dx[d] * dx[d];
    }
    var phi = alpha * h;
    for i in 0..dim {
        var fi = drift[i];
        for j in 0..dim { fi += a_cl[i * dim + j] * dx[j]; }
        phi += (-2.0 * dx[i]) * fi;
    }
    return h, phi;
}

fn test_1_hc4revise_cbf() {
    // 1a. 3D stable system inside loose bounding domain `[-3.0, 3.0]^3` with unit ball `r^2 = 1.0`.
    // HC4Revise must certify AND dramatically cut boxes checked compared to plain B&B!
    var dom3 = gfork_opt::CbfBox { dim: 3, .. };
    for d in 0..3 { dom3.x[d] = gfork_prism::Iv { lo: -3.0, hi: 3.0 }; }
    let c3: f64[3] = [0.0, 0.0, 0.0];
    let a3: f64[9] = [
        -1.2,  0.1,  0.0,
        -0.1, -1.2,  0.1,
         0.0, -0.1, -1.2,
    ];
    let dr3: f64[3] = [0.15, -0.1, 0.1];
    let cert_plain = gfork_opt::cbf_certify_quadratic(dom3, c3[..], 1.0, a3[..], dr3[..], 1.0, 2048, false);
    let cert_hc4 = gfork_opt::cbf_certify_quadratic(dom3, c3[..], 1.0, a3[..], dr3[..], 1.0, 2048, true);
    assert(cert_plain.certified && !cert_plain.refuted);
    assert(cert_hc4.certified && !cert_hc4.refuted);
    assert(cert_hc4.boxes_contracted > 0);
    assert(cert_hc4.boxes_checked < cert_plain.boxes_checked);

    // 1b. Soundness Hazard: unsafe system with localized outward drift pocket inside safe set (`r^2 = 1.0`).
    // HC4Revise MUST NOT falsely prune the unsafe pocket — it MUST refute with a verified counterexample!
    let a_bad: f64[4] = [-0.4, 0.0, 0.0, -0.4];
    let dr_bad: f64[2] = [0.95, 0.0]; // At x=(0.95, 0), h=0.0975 >= 0, x_dot = +0.57, L_f h = -1.08, phi < 0!
    let c2: f64[2] = [0.0, 0.0];
    var dom2 = gfork_opt::CbfBox { dim: 2, .. };
    dom2.x[0] = gfork_prism::Iv { lo: -2.5, hi: 2.5 };
    dom2.x[1] = gfork_prism::Iv { lo: -2.5, hi: 2.5 };
    let bad_hc4 = gfork_opt::cbf_certify_quadratic(dom2, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5, 2048, true);
    assert(!bad_hc4.certified && bad_hc4.refuted);
    let h_cex, phi_cex = gfork_opt::cbf_eval_quad_box(bad_hc4.cex_box, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5);
    assert(h_cex.lo >= 0.0 && phi_cex.hi < 0.0);

    // 1c. Enclosure preservation audit across 200 deterministic points on a partially-safe box:
    // Every point `x` in original box with `h(x) >= 0` MUST stay inside `cbf_hc4_contract_safe_set` output,
    // and every point `x` in box with `phi(x) <= 0` MUST stay inside `cbf_hc4_contract_unsafe_phi` output!
    var b_safe = gfork_opt::CbfBox { dim: 2, .. };
    b_safe.x[0] = gfork_prism::Iv { lo: 0.4, hi: 2.0 };
    b_safe.x[1] = gfork_prism::Iv { lo: -2.0, hi: 2.0 };
    var b_s_out = b_safe;
    let ne_s, t_s = gfork_opt::cbf_hc4_contract_safe_set(b_s_out, c2[..], 1.0);
    assert(ne_s && t_s);
    assert(b_s_out.x[0].hi <= 1.00001 && b_s_out.x[1].lo >= -0.92 && b_s_out.x[1].hi <= 0.92);

    // Test `cbf_hc4_contract_unsafe_phi` on BOTH `dp < 0` (tightening `lo` upward) and `dp > 0` (tightening `hi` downward),
    // asserting `t_p == true` (non-vacuous!) + strictly-safe `!ne_p` pruning + enclosure across 200 samples!
    // Note: `phi(x0, 0) = 0.5 + 0.3*x0^2 - 1.9*x0` crosses 0 at `x0 ≈ 0.275`, so `[0.10, 0.60]` straddles the root!
    var b_phi = gfork_opt::CbfBox { dim: 2, .. };
    b_phi.x[0] = gfork_prism::Iv { lo: 0.10, hi: 0.60 };
    b_phi.x[1] = gfork_prism::Iv { lo: -0.15, hi: 0.15 };
    var b_p_out = b_phi;
    let ne_p, t_p = gfork_opt::cbf_hc4_contract_unsafe_phi(b_p_out, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5);
    assert(ne_p && t_p);
    assert(b_p_out.x[0].lo > b_phi.x[0].lo);

    // Mirror case (`drift = -0.95`, `x0 in [-0.60, -0.10]`) exercises `dp > 0` tightening `hi` downward!
    let dr_neg: f64[2] = [-0.95, 0.0];
    var b_phi_pos = gfork_opt::CbfBox { dim: 2, .. };
    b_phi_pos.x[0] = gfork_prism::Iv { lo: -0.60, hi: -0.10 };
    b_phi_pos.x[1] = gfork_prism::Iv { lo: -0.15, hi: 0.15 };
    let ne_pp, t_pp = gfork_opt::cbf_hc4_contract_unsafe_phi(b_phi_pos, c2[..], 1.0, a_bad[..], dr_neg[..], 0.5);
    assert(ne_pp && t_pp && b_phi_pos.x[0].hi < -0.10);

    // Concave `phi` enclosure checks (`a_conc = 2*I, alpha = 0.5`, root at `x0 ≈ ±0.1784`) kill unsound
    // `pos_lo <-> pos_hi` / `dp.lo <-> dp.hi` mutants on BOTH `dp < 0` and `dp > 0` quadrants!
    let a_conc: f64[4] = [2.0, 0.0, 0.0, 2.0];
    let dr_cp: f64[2] = [1.0, 0.0];
    var b_c_neg = gfork_opt::CbfBox { dim: 2, .. };
    b_c_neg.x[0] = gfork_prism::Iv { lo: 0.0, hi: 0.5 };
    b_c_neg.x[1] = gfork_prism::Iv { lo: -0.1, hi: 0.1 };
    let ne_cn, t_cn = gfork_opt::cbf_hc4_contract_unsafe_phi(b_c_neg, c2[..], 1.0, a_conc[..], dr_cp[..], 0.5);
    let _, phi_c1 = eval_quad_point([0.18, 0.0][..], 2, c2[..], 1.0, a_conc[..], dr_cp[..], 0.5);
    assert(ne_cn && t_cn && phi_c1 <= 0.0 && b_c_neg.x[0].lo > 0.0 && b_c_neg.x[0].lo <= 0.18);

    let dr_cn: f64[2] = [-1.0, 0.0];
    var b_c_pos = gfork_opt::CbfBox { dim: 2, .. };
    b_c_pos.x[0] = gfork_prism::Iv { lo: -0.5, hi: 0.0 };
    b_c_pos.x[1] = gfork_prism::Iv { lo: -0.1, hi: 0.1 };
    let ne_cp, t_cp = gfork_opt::cbf_hc4_contract_unsafe_phi(b_c_pos, c2[..], 1.0, a_conc[..], dr_cn[..], 0.5);
    let _, phi_c2 = eval_quad_point([-0.18, 0.0][..], 2, c2[..], 1.0, a_conc[..], dr_cn[..], 0.5);
    assert(ne_cp && t_cp && phi_c2 <= 0.0 && b_c_pos.x[0].hi < 0.0 && b_c_pos.x[0].hi >= -0.18);

    // Strictly positive `phi` box with monotone gradient (`dp < 0` everywhere, `phi > 0` everywhere) -> `!ne_p` pruned!
    var b_safe_phi = gfork_opt::CbfBox { dim: 2, .. };
    b_safe_phi.x[0] = gfork_prism::Iv { lo: 0.05, hi: 0.20 };
    b_safe_phi.x[1] = gfork_prism::Iv { lo: -0.10, hi: 0.10 };
    let ne_sp, t_sp = gfork_opt::cbf_hc4_contract_unsafe_phi(b_safe_phi, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5);
    assert(!ne_sp && t_sp);

    // Subnormal point-box midpoint clamp check (must stay inside `[5e-324, 5e-324]`, never underflow to `0.0`!)
    var b_sub = gfork_opt::CbfBox { dim: 1, .. };
    b_sub.x[0] = gfork_prism::Iv { lo: 5e-324, hi: 5e-324 };
    let c1: f64[1] = [0.0];
    let a1: f64[1] = [-1.0];
    let d1: f64[1] = [0.0];
    let ps = gfork_opt::cbf_eval_centered_parts(b_sub, c1[..], 1.0, a1[..], d1[..], 1.0);
    assert(ps.m[0] >= ps.dx[0].lo && ps.m[0] <= ps.dx[0].hi);

    var rng: u64 = 0x54B1CBF01;
    var pt: f64[2] = [0.0, 0.0];
    for _ in 0..200 {
        rng = mix64(rng + 1);
        let u0 = ((rng >> 11) as f64) * (1.0 / 9007199254740992.0);
        rng = mix64(rng + 1);
        let u1 = ((rng >> 11) as f64) * (1.0 / 9007199254740992.0);
        pt[0] = b_safe.x[0].lo + u0 * (b_safe.x[0].hi - b_safe.x[0].lo);
        pt[1] = b_safe.x[1].lo + u1 * (b_safe.x[1].hi - b_safe.x[1].lo);
        let hp, _ = eval_quad_point(pt[..], 2, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5);
        if hp >= 0.0 {
            assert(pt[0] >= b_s_out.x[0].lo && pt[0] <= b_s_out.x[0].hi);
            assert(pt[1] >= b_s_out.x[1].lo && pt[1] <= b_s_out.x[1].hi);
        }
        pt[0] = b_phi.x[0].lo + u0 * (b_phi.x[0].hi - b_phi.x[0].lo);
        pt[1] = b_phi.x[1].lo + u1 * (b_phi.x[1].hi - b_phi.x[1].lo);
        let _, phip = eval_quad_point(pt[..], 2, c2[..], 1.0, a_bad[..], dr_bad[..], 0.5);
        if phip <= 0.0 {
            assert(pt[0] >= b_p_out.x[0].lo && pt[0] <= b_p_out.x[0].hi);
            assert(pt[1] >= b_p_out.x[1].lo && pt[1] <= b_p_out.x[1].hi);
        }
    }

    // 1d. Strictly outside safe set -> pruned empty (`ne == false`); NaN fail-closed!
    var b_out = gfork_opt::CbfBox { dim: 2, .. };
    b_out.x[0] = gfork_prism::Iv { lo: 1.5, hi: 2.5 };
    b_out.x[1] = gfork_prism::Iv { lo: 1.5, hi: 2.5 };
    let ne_out, _ = gfork_opt::cbf_hc4_contract_safe_set(b_out, c2[..], 1.0);
    assert(!ne_out);
    let nan_v = 0.0 / 0.0;
    let cert_nan = gfork_opt::cbf_certify_quadratic(dom2, c2[..], nan_v, a_bad[..], dr_bad[..], 0.5);
    assert(!cert_nan.certified && !cert_nan.refuted);

    print("PASS: 1_hc4revise_cbf (plain_boxes=", cert_plain.boxes_checked,
          " hc4_boxes=", cert_hc4.boxes_checked, " contracted=", cert_hc4.boxes_contracted, ")");
}

fn test_2_pareto_nlogn_and_hv3d() {
    // 2a. Exact rank parity across m=1, 2, 3, 4 with ties, exact duplicates, and multi-front clouds!
    var rng: u64 = 0x54B2A001;
    let dims: i64[4] = [1, 2, 3, 4];
    let counts: i64[4] = [60, 180, 120, 70];
    for case_i in 0..4 {
        let m = dims[case_i];
        let n = counts[case_i];
        var objs: f64[>..] = [];
        objs.resize(n * m, 0.0);
        for i in 0..n {
            if i > 0 && (i % 9) == 0 {
                // Deliberate exact duplicate of an earlier point!
                for d in 0..m { objs[i * m + d] = objs[(i - 3) * m + d]; }
            } else {
                for d in 0..m {
                    rng = mix64(rng + 1);
                    // Quantize to integers 0..11 so shared coordinates & ties are heavily exercised!
                    objs[i * m + d] = (rng % 12) * 0.5;
                }
            }
        }
        var got: i64[>..] = [];
        var want: i64[>..] = [];
        gfork_opt::pareto_nondominated_rank(objs[..], n, m, got);
        ref_pareto_rank_o_n2(objs[..], n, m, want);
        assert(got.len == n && want.len == n);
        for i in 0..n {
            assert(got[i] == want[i]);
        }
        // Verify `pareto_front_0` matches exact rank-0 set!
        var f0: i64[>..] = [];
        gfork_opt::pareto_front_0(objs[..], n, m, f0);
        var exp_f0: i64 = 0;
        for i in 0..n { if want[i] == 0 { exp_f0 += 1; } }
        assert(f0.len == exp_f0);
        for idx in f0 { assert(want[idx] == 0); }
    }

    // 2b. Adversarial 2D duplicate/shared-x/shared-y, negative coords, `-0.0`/`+0.0` ties, & crowding distance!
    let adv2: f64[12] = [
        -1.0,  5.0,  // 0: rank 0
        -1.0,  5.0,  // 1: exact dup -> rank 0
         0.0,  5.0,  // 2: dominated by 0,1 -> rank 1
        -0.0,  5.0,  // 3: -0.0 == +0.0 dup of 2 -> rank 1
         0.0, -3.0,  // 4: rank 0
         3.0,  5.0,  // 5: dominated by 2,3 -> rank 2
    ];
    var adv_r: i64[>..] = [];
    gfork_opt::pareto_nondominated_rank(adv2[..], 6, 2, adv_r);
    assert(adv_r.len == 6 && adv_r[0] == 0 && adv_r[1] == 0 && adv_r[2] == 1 &&
           adv_r[3] == 1 && adv_r[4] == 0 && adv_r[5] == 2);

    // Crowding distance: interior point finite & positive, boundaries `1e18`, OOB/NaN fail-closed!
    let cd_objs: f64[6] = [-2.0, 4.0, 0.0, 1.0, 3.0, -1.0];
    let cd_idx: i64[3] = [0, 1, 2];
    var cd_out: f64[>..] = [];
    gfork_opt::pareto_crowding_distance(cd_objs[..], 2, cd_idx[..], cd_out);
    assert(cd_out.len == 3 && cd_out[0] >= 1e17 && cd_out[2] >= 1e17 && cd_out[1] > 0.0 && cd_out[1] < 10.0);
    let oob_idx: i64[2] = [0, 9];
    gfork_opt::pareto_crowding_distance(cd_objs[..], 2, oob_idx[..], cd_out);
    assert(cd_out.len == 0);
    let nan_cd: f64[4] = [1.0, 0.0 / 0.0, 2.0, 1.0];
    let cd_idx2: i64[2] = [0, 1];
    gfork_opt::pareto_crowding_distance(nan_cd[..], 2, cd_idx2[..], cd_out);
    assert(cd_out.len == 0);

    // 2c. Fail-closed on NaN/Inf objective (must NOT silently place NaN on Front 0!)
    let bad_objs: f64[6] = [1.0, 2.0, 0.0 / 0.0, 1.0, 2.0, 1.0];
    var bad_r: i64[>..] = [];
    gfork_opt::pareto_nondominated_rank(bad_objs[..], 3, 2, bad_r);
    assert(bad_r.len == 0);
    gfork_opt::pareto_front_0(bad_objs[..], 3, 2, bad_r);
    assert(bad_r.len == 0);

    // 2d. O(N log N) scale smoke on N=2000 2D points (verifies front-0 dominance invariant!).
    let n_big: i64 = 2000;
    var big_o: f64[>..] = [];
    big_o.resize(n_big * 2, 0.0);
    for i in 0..n_big {
        rng = mix64(rng + 1);
        big_o[i * 2] = (rng & 65535) / 65535.0;
        rng = mix64(rng + 1);
        big_o[i * 2 + 1] = (rng & 65535) / 65535.0;
    }
    var big_r: i64[>..] = [];
    gfork_opt::pareto_nondominated_rank(big_o[..], n_big, 2, big_r);
    assert(big_r.len == n_big);
    var f0_big: i64[>..] = [];
    gfork_opt::pareto_front_0(big_o[..], n_big, 2, f0_big);
    assert(f0_big.len >= 2);
    for idx in f0_big { assert(big_r[idx] == 0); }

    // 2e. Exact 3D HV treap sweep-line parity vs brute-force z-slice oracle across 5 clouds!
    for trial in 0..5 {
        let n3: i64 = 45 + trial * 15;
        var y0: f64[>..] = [];
        var y1: f64[>..] = [];
        var y2: f64[>..] = [];
        for i in 0..n3 {
            rng = mix64(rng + 1);
            y0.push((rng % 15) * 0.4);
            rng = mix64(rng + 1);
            y1.push((rng % 15) * 0.4);
            rng = mix64(rng + 1);
            y2.push((rng % 10) * 0.5); // deliberate z ties!
        }
        let hv_fast = gfork_opt::pareto_hv_3d(y0[..], y1[..], y2[..], 5.5, 5.5, 4.8);
        let hv_ref = ref_pareto_hv_3d(y0[..], y1[..], y2[..], 5.5, 5.5, 4.8);
        assert(abs(hv_fast - hv_ref) < 1e-9);
    }
    // NaN ref fails closed to 0.0
    let z0: f64[2] = [1.0, 2.0];
    assert(gfork_opt::pareto_hv_3d(z0[..], z0[..], z0[..], 0.0 / 0.0, 4.0, 4.0) == 0.0);

    print("PASS: 2_pareto_nlogn_and_hv3d (m=1..4 exact parity, N=2000 2D front=", f0_big.len, ", 5/5 3D HV exact)");
}

fn test_3_director_pacer_and_clp_seeding() {
    // 3a. DirectorPacer cycles BuildUp -> Peak -> Relax -> BuildUp & stays clamped!
    var dp = gfork_opt::director_init(0.15, 0.90, 5, 4, 0.30);
    var saw_buildup = false;
    var saw_peak = false;
    var saw_relax = false;
    for t in 0..40 {
        let m = if t % 12 < 6 { 0.2 } else { 2.5 };
        let inten = gfork_opt::director_step(dp, m);
        assert(inten >= 0.15 && inten <= 0.90);
        if dp.phase == gfork_opt::DIRECTOR_BUILDUP { saw_buildup = true; }
        if dp.phase == gfork_opt::DIRECTOR_PEAK { saw_peak = true; }
        if dp.phase == gfork_opt::DIRECTOR_RELAX { saw_relax = true; }
    }
    assert(saw_buildup && saw_peak && saw_relax && dp.transitions >= 3);
    // NaN margin must not poison stress_ewma or intensity!
    let prev_ewma = dp.stress_ewma;
    let inten_nan = gfork_opt::director_step(dp, 0.0 / 0.0);
    assert(is_finite(inten_nan) && dp.stress_ewma == prev_ewma);

    // 3b. CLP outward-rounded linear box contractor: tight narrowing + fail-closed contradiction!
    var lo: f64[2] = [0.0, 0.0];
    var hi: f64[2] = [1.0, 1.0];
    let c_sum: f64[2] = [1.0, 1.0];   // x0 + x1 <= 0.35
    let c_x0:  f64[2] = [-1.0, 0.0];  // -x0 <= -0.25  => x0 >= 0.25
    let c_x1:  f64[2] = [0.0, -1.0];  // -x1 <= -0.05  => x1 >= 0.05
    assert(gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_x0[..], -0.25));
    assert(gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_x1[..], -0.05));
    assert(gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_sum[..], 0.35));
    // Exact feasible region is x0 in [0.25, 0.30], x1 in [0.05, 0.10] (with outward ULP rounding!).
    assert(lo[0] <= 0.25 && lo[0] >= 0.249999 && hi[0] >= 0.30 && hi[0] <= 0.300001);
    assert(lo[1] <= 0.05 && lo[1] >= 0.049999 && hi[1] >= 0.10 && hi[1] <= 0.100001);

    // Contradiction (`x0 <= 0.10` after `x0 >= 0.25`), degenerate `0 <= -1`, & NaN MUST all return false!
    let c_bad: f64[2] = [1.0, 0.0];
    assert(!gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_bad[..], 0.10));
    let c_zero: f64[2] = [0.0, 0.0];
    assert(!gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_zero[..], -1.0));
    assert(gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_zero[..], 0.0));
    assert(!gfork_opt::clp_contract_linear_le(lo[..], hi[..], c_bad[..], 0.0 / 0.0));

    // 3c. Stall-triggered CLP boundary seeding escapes needle-in-a-haystack plateau!
    var camp = gfork_opt::FalsifyCampaign {};
    gfork_opt::falsify_campaign_init(camp, 16, 2, 2, 2, 99);
    // Linear guard constraints isolating the bug pocket `[0.72, 0.76] x [0.18, 0.22]`:
    let amat: f64[8] = [
        -1.0,  0.0, // x0 >= 0.72
         1.0,  0.0, // x0 <= 0.76
         0.0, -1.0, // x1 >= 0.18
         0.0,  1.0, // x1 <= 0.22
    ];
    let rhs: f64[4] = [-0.72, 0.76, -0.18, 0.22];
    let feas, n_seed = gfork_opt::falsify_stall_clp_seed(camp, amat[..], rhs[..], 4, 1, 777) { a, g, s, d =>
        let _ = a; let _ = s;
        d[0] = g[0]; d[1] = g[1];
        let in_bug = g[0] >= 0.725 && g[0] <= 0.755 && g[1] >= 0.185 && g[1] <= 0.215;
        if in_bug { -0.5 } else { 1.0 + abs(g[0] - 0.74) + abs(g[1] - 0.20) }
    };
    assert(feas && n_seed >= 1 && camp.bugs_found >= 1 && camp.best_rho <= 0.0);

    // Inconsistent CLP constraints fail closed with ZERO archive mutations!
    let prev_evals = camp.evals;
    let bad_a: f64[4] = [-1.0, 0.0, 1.0, 0.0];
    let bad_r: f64[2] = [-0.8, 0.2];
    let feas_b, n_b = gfork_opt::falsify_stall_clp_seed(camp, bad_a[..], bad_r[..], 2, 0, 5) { a, g, s, d =>
        let _ = a; let _ = g; let _ = s; let _ = d;
        1.0
    };
    assert(!feas_b && n_b == 0 && camp.evals == prev_evals);

    print("PASS: 3_director_pacer_and_clp_seeding (transitions=", dp.transitions,
          " clp_seeded=", n_seed, " bugs=", camp.bugs_found, ")");
}

// Deceptive trap-basin protocol for Go-Explore + GGPO verification (`EXP-VF6` archetype):
//   - Branch 0 (trap basin): `phase == 1`, lowers margin down to `0.05` quickly, NEVER breaches!
//   - Branch 1 (real bug):   requires stepping `phase = 0 -> 2 -> 3 -> 4 (breach)` even though
//     `phase = 2` temporarily raises margin (`1.6`) above the trap basin (`0.05`)!
struct TrapProto {
    phase:   i64 = 0,
    trap_d:  i64 = 0,
    good_d:  i64 = 0,
    breach:  bool = false,
}

pure fn trap_cell(s: const TrapProto&) -> u64 {
    return ((s.phase as! u64) << 8) | ((min(s.good_d, 7) as! u64) << 3) | (min(s.trap_d, 3) as! u64);
}

fn trap_step(s: TrapProto&, rng: u64&, swarm: u64, intensity: f64) -> u32 {
    let _ = swarm;
    rng = mix64(rng + 1);
    let r = (rng % 100) as i64;
    if s.phase == 0 {
        if r < 70 { s.phase = 1; s.trap_d = 1; }
        else { s.phase = 2; s.good_d = 1; }
    } else if s.phase == 1 {
        if s.trap_d < 3 { s.trap_d += 1; }
    } else if s.phase == 2 {
        if intensity >= 0.40 && r < 45 { s.phase = 3; s.good_d = 2; }
    } else if s.phase == 3 {
        if intensity >= 0.70 && r < 50 { s.phase = 4; s.good_d = 3; s.breach = true; }
    }
    return ((s.phase * 17 + s.good_d * 5 + s.trap_d) as! u32);
}

pure fn trap_margin(s: const TrapProto&) -> f64 {
    if s.breach { return -1.0; }
    if s.phase == 1 { return max(0.05, 0.30 - 0.08 * (s.trap_d as f64)); }
    if s.phase == 2 { return 1.60; }
    if s.phase == 3 { return 0.90; }
    return 1.00;
}

// Deterministic lockstep state for GGPO causal-necessity shrink:
// Breach occurs iff fault at step 4 (code 3) AND fault at step 13 (code 5) are BOTH enabled!
struct GgpoState {
    step:    i64  = 0,
    armed:   bool = false,
    breach:  bool = false,
}

fn ggpo_step(s: GgpoState&, step_seed: u64, fault_on: u8) -> u32 {
    let _ = step_seed;
    if s.step == 4 && fault_on == 3 { s.armed = true; }
    if s.step == 13 && fault_on == 5 && s.armed { s.breach = true; }
    s.step += 1;
    return s.step as! u32;
}

pure fn ggpo_margin(s: const GgpoState&) -> f64 {
    return if s.breach { -1.0 } else { 1.0 };
}

// Non-monotone 2-pass GGPO test: fault 0 (early shield) suppresses the step-1 auto-breach unless
// fault 2 ALSO fires; once fault 0 is dropped in pass 1, fault 2 becomes redundant and MUST drop in pass 2!
struct GgpoNonMono {
    step:   i64  = 0,
    shield: bool = false,
    breach: bool = false,
}

fn ggpo_nm_step(s: GgpoNonMono&, step_seed: u64, fault_on: u8) -> u32 {
    let _ = step_seed;
    if s.step == 0 && fault_on != 0 { s.shield = true; }
    if s.step == 1 && !s.shield { s.breach = true; }
    if s.step == 2 && s.shield && fault_on != 0 { s.breach = true; }
    s.step += 1;
    return s.step as! u32;
}

pure fn ggpo_nm_margin(s: const GgpoNonMono&) -> f64 {
    return if s.breach { -1.0 } else { 1.0 };
}

fn test_4_go_explore_and_ggpo_shrink() {
    // 4a. Go-Explore cell-keyed archive escapes trap basin & triggers real breach!
    var w_seeds: u64[>..] = [];
    var w_swarms: u64[>..] = [];
    var w_ints: f64[>..] = [];
    let rep = gfork_opt::multiverse_hunt_go_explore(
        TrapProto {}, 4000, 16, 42, w_seeds, w_swarms, w_ints,
        trap_cell, trap_step, trap_margin
    );
    assert(rep.bug_found && rep.min_margin < 0.0 && rep.unique_cells >= 3 && w_seeds.len > 0);
    assert(w_seeds.len == w_swarms.len && w_seeds.len == w_ints.len);

    // Verify deterministic replay of emitted winning trace reproduces the breach!
    var replay_s = TrapProto {};
    for i in 0..w_seeds.len {
        var sr = w_seeds[i];
        let _ = trap_step(replay_s, sr, w_swarms[i], w_ints[i]);
    }
    assert(trap_margin(replay_s) < 0.0);

    // 4b. GGPO lockstep rollback causal-necessity shrink: 12 noisy faults -> exact 2 causal faults {4:3, 13:5}
    // preserving multi-valued `u8` fault codes!
    var seeds20: u64[20] = [0; 20];
    var faults20: u8[20] = [0; 20];
    for i in 0..20 {
        seeds20[i] = mix64((i + 1) as! u64);
        if (i % 2) == 0 || i == 13 || i == 7 { faults20[i] = 1; }
    }
    faults20[4] = 3;
    faults20[13] = 5;
    let sh = gfork_opt::ggpo_shrink_causal_faults(GgpoState {}, seeds20[..], faults20[..], ggpo_step, ggpo_margin);
    assert(sh.reproduced && sh.orig_faults == 12 && sh.min_faults == 2);
    for i in 0..20 {
        if i == 4 { assert(faults20[i] == 3); }
        else if i == 13 { assert(faults20[i] == 5); }
        else { assert(faults20[i] == 0); }
    }

    // 4c. Non-monotone multi-pass 1-minimality check: {0:1, 2:1} -> pass 1 drops 0, pass 2 drops 2 -> min_faults == 0!
    let seeds3: u64[3] = [1, 2, 3];
    var nm_f: u8[3] = [1, 0, 1];
    let sh_nm = gfork_opt::ggpo_shrink_causal_faults(GgpoNonMono {}, seeds3[..], nm_f[..], ggpo_nm_step, ggpo_nm_margin);
    assert(sh_nm.reproduced && sh_nm.orig_faults == 2 && sh_nm.min_faults == 0 && nm_f[0] == 0 && nm_f[2] == 0);

    // 4d. Fail-closed GGPO shrink when initial trace does NOT reproduce any bug!
    var clean_f: u8[20] = [0; 20];
    clean_f[4] = 3; // missing step 13 -> no breach!
    let sh_no = gfork_opt::ggpo_shrink_causal_faults(GgpoState {}, seeds20[..], clean_f[..], ggpo_step, ggpo_margin);
    assert(!sh_no.reproduced && sh_no.min_faults == 0);

    print("PASS: 4_go_explore_and_ggpo_shrink (bug_step=", rep.bug_step,
          " cells=", rep.unique_cells, " ggpo=", sh.orig_faults, "->", sh.min_faults, ")");
}

fn test_5_static_calm_and_escrow_proofs() {
    // 5a. Pure idempotent monotone join-semilattice ops -> CALM_TIER_MONOTONE -> VSR elided in live `flow::commit_step_calm`!
    let mono_ops: gfork_crdt::CalmOpKind[3] = [
        gfork_crdt::CalmOpKind.AddOnly,
        gfork_crdt::CalmOpKind.JoinMerge,
        gfork_crdt::CalmOpKind.MaxMonotone,
    ];
    let base_meta = flow::StepMeta { n_ev: 1, n_fx: 0, has_non_monotone_guard: false, external_http: false, .. };
    let v_mono, r_mono, ok_mono = flow::seal_from_calm_ops(base_meta, mono_ops[..], false, "add_counter");
    assert(ok_mono && r_mono.tier == gfork_crdt::CALM_TIER_MONOTONE && r_mono.calm_safe && !r_mono.escrow_eligible);
    let plan_mono = flow::compute_verified_prune_plan(v_mono);
    assert(plan_mono.prune_vsr_consensus && plan_mono.prune_idem);

    // 5b. Hazard: EVERY non-monotone op MUST be rejected fail-closed (`!calm_safe`, `!escrow_eligible`, `!prune_vsr`)!
    let non_mono_all: gfork_crdt::CalmOpKind[7] = [
        gfork_crdt::CalmOpKind.Delete,
        gfork_crdt::CalmOpKind.Overwrite,
        gfork_crdt::CalmOpKind.Reset,
        gfork_crdt::CalmOpKind.NegatedRead,
        gfork_crdt::CalmOpKind.UniqueCheck,
        gfork_crdt::CalmOpKind.ThresholdBranch,
        gfork_crdt::CalmOpKind.ExternalEffect,
    ];
    for bad_op in non_mono_all {
        let pair_ops: gfork_crdt::CalmOpKind[2] = [gfork_crdt::CalmOpKind.AddOnly, bad_op];
        let v_bad, r_bad, ok_bad = flow::seal_from_calm_ops(base_meta, pair_ops[..], false, "mixed_bad");
        assert(!ok_bad && r_bad.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !r_bad.calm_safe && !r_bad.escrow_eligible);
        assert(r_bad.reject_idx == 1 && r_bad.reject_op == bad_op);
        let plan_bad = flow::compute_verified_prune_plan(v_bad);
        assert(!plan_bad.prune_vsr_consensus);
    }

    // 5c. Empty ops, strong invariant, `raw.has_non_monotone_guard == true`, `n_fx > 0`, & `n_fx < 0` MUST all fail closed!
    let empty_ops: gfork_crdt::CalmOpKind[0] = [];
    let v_emp, r_emp, ok_emp = flow::seal_from_calm_ops(base_meta, empty_ops[..], false, "empty");
    assert(!ok_emp && r_emp.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !flow::compute_verified_prune_plan(v_emp).prune_vsr_consensus);

    let v_str, r_str, ok_str = flow::seal_from_calm_ops(base_meta, mono_ops[..], true, "strong_inv");
    assert(!ok_str && r_str.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !r_str.calm_safe && !r_str.escrow_eligible);
    assert(!flow::compute_verified_prune_plan(v_str).prune_vsr_consensus);

    // Default `StepMeta {}` has `has_non_monotone_guard == true` -> MUST NOT be silently clobbered!
    let guarded_meta = flow::StepMeta { n_ev: 1, n_fx: 0, has_non_monotone_guard: true, external_http: false, .. };
    let v_grd, r_grd, ok_grd = flow::seal_from_calm_ops(guarded_meta, mono_ops[..], false, "guarded");
    assert(!ok_grd && r_grd.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !flow::compute_verified_prune_plan(v_grd).prune_vsr_consensus);

    let fx_meta = flow::StepMeta { n_ev: 1, n_fx: 1, has_non_monotone_guard: false, external_http: false, .. };
    let v_fx, r_fx, ok_fx = flow::seal_from_calm_ops(fx_meta, mono_ops[..], false, "with_fx");
    assert(!ok_fx && r_fx.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !r_fx.calm_safe && !r_fx.escrow_eligible);
    assert(!flow::compute_verified_prune_plan(v_fx).prune_vsr_consensus);

    let neg_fx_meta = flow::StepMeta { n_ev: 1, n_fx: -1, has_non_monotone_guard: false, external_http: false, .. };
    let v_nfx, r_nfx, ok_nfx = flow::seal_from_calm_ops(neg_fx_meta, mono_ops[..], false, "neg_fx");
    assert(!ok_nfx && r_nfx.tier == gfork_crdt::CALM_TIER_STRONG_VSR && !flow::compute_verified_prune_plan(v_nfx).prune_vsr_consensus);

    // 5d. Bounded-rights Escrow ops (including non-idempotent `EscrowGrant`!) -> CALM_TIER_ESCROW:
    // NEVER claims `has_idem_law` / `prune_idem` or raw VSR elision!
    let grant_only: gfork_crdt::CalmOpKind[1] = [gfork_crdt::CalmOpKind.EscrowGrant];
    let v_gr, r_gr, ok_gr = flow::seal_from_calm_ops(base_meta, grant_only[..], false, "escrow_grant");
    let plan_gr = flow::compute_verified_prune_plan(v_gr);
    assert(!ok_gr && r_gr.tier == gfork_crdt::CALM_TIER_ESCROW && !r_gr.calm_safe && r_gr.escrow_eligible &&
           !plan_gr.prune_vsr_consensus && !plan_gr.prune_idem);

    let esc_ops: gfork_crdt::CalmOpKind[3] = [
        gfork_crdt::CalmOpKind.EscrowGrant,
        gfork_crdt::CalmOpKind.EscrowConsume,
        gfork_crdt::CalmOpKind.EscrowTransfer,
    ];
    let v_esc, r_esc, ok_esc = flow::seal_from_calm_ops(base_meta, esc_ops[..], false, "stock_escrow");
    assert(!ok_esc && r_esc.tier == gfork_crdt::CALM_TIER_ESCROW && !r_esc.calm_safe && r_esc.escrow_eligible);
    assert(!flow::compute_verified_prune_plan(v_esc).prune_vsr_consensus);

    // 5e. End-to-end live `flow::commit_step_calm` over `SimBlockDev`:
    // Monotone plan elides VSR (`vsr_elided == true`), non-monotone Delete plan forces VSR (`vsr_elided == false`)!
    var s = sim::Sim {}; sim::init_seed(s, 77, 20000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 131072, disk_cap_bytes: 524288 }));
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "calm_test", 3));

    let _, _, app1, elided1, ok1 = flow::commit_step_calm<i64, i64>(
        kv, core, dev, s, part, "obj_mono", "idem1", 42, true, false, 0, plan_mono, "fused"
    );
    assert(ok1 && app1 && elided1);

    let del_ops: gfork_crdt::CalmOpKind[2] = [gfork_crdt::CalmOpKind.AddOnly, gfork_crdt::CalmOpKind.Delete];
    let v_del, _, _ = flow::seal_from_calm_ops(base_meta, del_ops[..], false, "obj_del");
    let plan_del = flow::compute_verified_prune_plan(v_del);
    let _, _, app2, elided2, ok2 = flow::commit_step_calm<i64, i64>(
        kv, core, dev, s, part, "obj_del", "idem2", 99, true, false, 0, plan_del, "fused"
    );
    assert(ok2 && app2 && !elided2);

    // 5f. Negative compile-time `#calm` rejection matrix (6 vectors in 1 batch!):
    //   (1) AWSet/EWFlag/PacAwSet/DotKernel on `#calm`
    //   (2) Transitive `EscrowCounter` wrapper/alias on `#calm`
    //   (3) Field-level `#financial` on `#calm`
    //   (4) Transitive `#financial` inner struct on `#calm`
    //   (5) `sealed struct ... invariant` + `#calm`
    //   (6) Non-struct `#calm` target (enum)
    var gbin: u8[>..] = [];
    resolve_goose_bin(gbin);
    assert(gbin.len > 0);
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let neg_cases: (const u8[:])[6] = [
        "import gfork_crdt;\n#calm\nstruct BadCalmSet { s: gfork_crdt::EWFlag = gfork_crdt::EWFlag {}, }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
        "import gfork_crdt;\ntype EscAlias = gfork_crdt::EscrowCounter;\nstruct EscWrap { e: EscAlias = gfork_crdt::EscrowCounter {}, }\n#calm\nstruct BadTransEsc { w: EscWrap = EscWrap {}, }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
        "import gfork_crdt;\n#calm\nstruct BadFieldFin { #financial c: gfork_crdt::GCounter = gfork_crdt::GCounter {}, }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
        "import gfork_crdt;\n#financial\nstruct FinInner { bal: i64 = 0, }\n#calm\nstruct BadTransFin { inner: FinInner = FinInner {}, }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
        "import gfork_crdt;\n#calm\nsealed struct BadSealed invariant self.x > 0 { x: i64 = 1 }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
        "import gfork_crdt;\n#calm\nenum BadCalmEnum { A, B }\n#check #run gfork_crdt::verify_calm_annotated_structs();\nfn main() {}\n",
    ];
    let neg_needles: (const u8[:])[6] = [
        "non-monotone field",
        "non-monotone field",
        "strong-invariant struct",
        "strong-invariant struct",
        "strong-invariant struct",
        "must target a struct",
    ];
    for ci in 0..6 {
        let neg_path = str(td[..], "/gfork_54b_bad_calm_", pid(), "_", ci, ".goose");
        assert(write_file(neg_path[..], neg_cases[ci]));
        var p_out: u8[>..] = [];
        var p_err: u8[>..] = [];
        let rc_neg = proc::run4(gbin[..], "check", "--no-cache", neg_path[..], p_out, p_err);
        let _ = delete_file(neg_path[..]);
        assert(rc_neg != 0);
        assert(find_bytes(p_err[..], neg_needles[ci]) >= 0 || find_bytes(p_out[..], neg_needles[ci]) >= 0);
    }

    print("PASS: 5_static_calm_and_escrow_proofs (7/7 non-mono, 6/6 compile-time #calm bans, Escrow ok, live VSR elision ok)");
}

fn main() {
    test_1_hc4revise_cbf();
    test_2_pareto_nlogn_and_hv3d();
    test_3_director_pacer_and_clp_seeding();
    test_4_go_explore_and_ggpo_shrink();
    test_5_static_calm_and_escrow_proofs();
    print("PASS: phase54b_opt_calm_verify (5/5 ALL PASSED)");
}
