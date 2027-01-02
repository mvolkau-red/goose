// Phase 40 Stage 40A Verification Suite (`test/phase40a_prism_verify.goose`):
//   [1/8] ADR-0058 outward-rounded IEEE-754 interval arithmetic + Z3 contracts
//   [2/8] Haddad-Monmege / Baier CAV '17 cyclic MDP (MEC collapse + OVI + II)
//   [3/8] Slow-mixing chain (p=1e-4): exact bracketing + fail-closed Inconclusive on cap expiry
//   [4/8] Exact analytical IMDP simplex extremes (0.38 / 0.68), non-graph-preserving IMDP & Conformal intervals
//   [5/8] G3 TLA+ CSR bridge (`build_mdp_from_tla_csr`) + G4 `spec::Emitter` weighted bridge (`build_mdp_from_spec`)
//   [6/8] Dogfood #1: `gfork_stream` bounded-retry lease IMDP (`Pmin(<> Acked) >= 1-1e-6`, `Pmax(<> Dlq) <= 1e-6`)
//   [7/8] Dogfood #2: `gfork_vsr` randomized election/quorum commit IMDP (`Pmin(<> <= 20 commit) >= 1-1e-6`)
//   [8/8] Round-1 soundness regressions (Abel boundaries, non-graph-preserving MEC/S0, k=40 heapsort, validator)
import spec, gfork_prism;

// ---- [1/8] ADR-0058 Outward Rounding & Z3 Proofs ----
fn test_interval_and_z3() {
    assert(gfork_prism::fl_next_down(1.0) < 1.0 && 1.0 < gfork_prism::fl_next_up(1.0));
    assert(gfork_prism::fl_next_up(0.0) > 0.0 && gfork_prism::fl_next_down(0.0) < 0.0);
    let neg_zero = -0.0;
    assert(gfork_prism::fl_next_up(neg_zero) > 0.0 && gfork_prism::fl_next_down(neg_zero) < 0.0);
    // Outward-rounded 1/3 strictly brackets exact 1/3
    let third_lo = gfork_prism::div_dn(1.0, 3.0);
    let third_hi = gfork_prism::div_up(1.0, 3.0);
    assert(third_lo < third_hi && third_lo * 3.0 <= 1.0 && third_hi * 3.0 >= 1.0);
    // Exact identities do not drift
    assert(gfork_prism::mul_dn(0.0, 0.5) == 0.0 && gfork_prism::mul_up(0.0, 0.5) == 0.0);
    assert(gfork_prism::add_dn(0.0, 0.25) == 0.25 && gfork_prism::add_up(0.0, 0.25) == 0.25);
    assert(gfork_prism::div_dn(0.5, 0.5) == 1.0 && gfork_prism::div_up(0.5, 0.5) == 1.0);
    // Z3-verified invariants
    assert(gfork_prism::z3_prove_ieee754_next_up_pos(0x3FF0000000000000) == 0x3FF0000000000001);
    assert(gfork_prism::z3_prove_ieee754_next_down_pos(0x3FF0000000000000) == 0x3FEFFFFFFFFFFFFF);
    assert(gfork_prism::z3_prove_simplex_take(700000, 500000) == 300000);
    assert(gfork_prism::z3_prove_verdict_fail_closed(900000, 950000, 800000) == 1);
    assert(gfork_prism::z3_prove_verdict_fail_closed(500000, 700000, 800000) == -1);
    assert(gfork_prism::z3_prove_verdict_fail_closed(700000, 900000, 800000) == 0);
    print("  [1/8] ADR-0058 outward-rounded IEEE-754 arithmetic + Z3 contracts: PASS");
}

// ---- [2/8] Haddad-Monmege / Baier CAV '17 Cyclic MDP Trap (MEC Collapse + OVI) ----
fn test_cyclic_mdp_mec_ovi() {
    // States: 0 <-> 1 form a zero-reward MEC under act 0; state 1 has exiting act 1 -> 0.5*2(Target) + 0.5*3(Sink).
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);

    // s=0: act 0 -> 1 (p=1.0)
    gfork_prism::mdp_begin_state(m);
    let s0_d: u32[1] = [1];
    let s0_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, s0_d[..], s0_p[..]);

    // s=1: act 0 -> 0 (p=1.0, traps in MEC!); act 1 -> 2 (0.5), 3 (0.5)
    gfork_prism::mdp_begin_state(m);
    let s1a_d: u32[1] = [0];
    let s1a_p: f64[1] = [1.0];
    let s1b_d: u32[2] = [2, 3];
    let s1b_p: f64[2] = [0.5, 0.5];
    gfork_prism::mdp_add_choice_exact(m, 0, s1a_d[..], s1a_p[..]);
    gfork_prism::mdp_add_choice_exact(m, 1, s1b_d[..], s1b_p[..]);

    // s=2 (Target absorbing), s=3 (Sink absorbing)
    gfork_prism::mdp_begin_state(m);
    let s2_d: u32[1] = [2];
    let s2_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, s2_d[..], s2_p[..]);

    gfork_prism::mdp_begin_state(m);
    let s3_d: u32[1] = [3];
    let s3_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, s3_d[..], s3_p[..]);
    gfork_prism::mdp_finalize(m);
    assert(gfork_prism::mdp_validate(m));

    let targets: u8[4] = [0, 0, 1, 0];
    let cfg_max = gfork_prism::PrismConfig { eps: 1e-9, max_iters: 1000, use_ovi: true, cmp: .CmpGe, threshold: 0.499999 };
    let rmax = gfork_prism::prism_reach(m, targets[..], .PmaxOpt, cfg_max);
    assert(rmax.mecs_collapsed >= 1);
    assert(rmax.verdict == .Pass);
    assert(rmax.p_lo <= 0.5 && rmax.p_hi >= 0.5 && (rmax.p_hi - rmax.p_lo) <= 1e-8);

    // Pmin on the same cyclic MDP: policy stays in {0, 1} MEC forever -> exact 0.0!
    let cfg_min = gfork_prism::PrismConfig { eps: 1e-9, max_iters: 1000, use_ovi: true, cmp: .CmpLe, threshold: 1e-9 };
    let rmin = gfork_prism::prism_reach(m, targets[..], .PminPess, cfg_min);
    assert(rmin.verdict == .Pass && rmin.p_lo == 0.0 && rmin.p_hi == 0.0);

    // Competing-action 3-state MDP: act 0 -> 0.5*s0 + 0.375*Target + 0.125*Sink (P* = 0.75);
    // act 1 -> 0.4*s0 + 0.2*Target + 0.4*Sink (P* = 1/3).
    var m2 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m2, 3, 1);
    gfork_prism::mdp_begin_state(m2);
    let a0_d: u32[3] = [0, 1, 2];
    let a0_p: f64[3] = [0.5, 0.375, 0.125];
    let a1_p: f64[3] = [0.4, 0.2, 0.4];
    gfork_prism::mdp_add_choice_exact(m2, 0, a0_d[..], a0_p[..]);
    gfork_prism::mdp_add_choice_exact(m2, 1, a0_d[..], a1_p[..]);
    gfork_prism::mdp_begin_state(m2);
    let t1_d: u32[1] = [1];
    let t1_p: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m2, 0, t1_d[..], t1_p[..]);
    gfork_prism::mdp_begin_state(m2);
    let t2_d: u32[1] = [2];
    gfork_prism::mdp_add_choice_exact(m2, 0, t2_d[..], t1_p[..]);
    gfork_prism::mdp_finalize(m2);
    let tg2: u8[3] = [0, 1, 0];
    let r2_max = gfork_prism::prism_reach(m2, tg2[..], .PmaxOpt, gfork_prism::PrismConfig { eps: 1e-8, max_iters: 5000, use_ovi: true });
    assert(r2_max.ovi_certified && r2_max.p_lo <= 0.75 && r2_max.p_hi >= 0.75 && (r2_max.p_hi - r2_max.p_lo) <= 1e-7);
    let r2_min = gfork_prism::prism_reach(m2, tg2[..], .PminPess, gfork_prism::PrismConfig { eps: 1e-8, max_iters: 5000, use_ovi: true });
    let third = 1.0 / 3.0;
    assert(r2_min.ovi_certified && r2_min.p_lo <= third && r2_min.p_hi >= third && (r2_min.p_hi - r2_min.p_lo) <= 1e-7);
    print("  [2/8] Haddad-Monmege / Baier CAV '17 cyclic MDP (MEC collapse + OVI): PASS");
}

// ---- [3/8] Slow-Mixing Chain (p=1e-4) + Fail-Closed Inconclusive Gate ----
fn test_slow_mixing_and_fail_closed() {
    // s0 -> (1 - 1e-4)*s0 + 1e-4*s1; s1 -> 0.7*s2(Target) + 0.3*s3(Sink). Exact P*(s0) = 0.7!
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);
    gfork_prism::mdp_begin_state(m);
    let d0: u32[2] = [0, 1];
    let p0: f64[2] = [0.9999, 0.0001];
    gfork_prism::mdp_add_choice_exact(m, 0, d0[..], p0[..]);
    gfork_prism::mdp_begin_state(m);
    let d1: u32[2] = [2, 3];
    let p1: f64[2] = [0.7, 0.3];
    gfork_prism::mdp_add_choice_exact(m, 0, d1[..], p1[..]);
    gfork_prism::mdp_begin_state(m);
    let d2: u32[1] = [2];
    let p2: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d2[..], p2[..]);
    gfork_prism::mdp_begin_state(m);
    let d3: u32[1] = [3];
    gfork_prism::mdp_add_choice_exact(m, 0, d3[..], p2[..]);
    gfork_prism::mdp_finalize(m);
    let tg: u8[4] = [0, 0, 1, 0];

    // Tiny iter budget MUST fail closed as Inconclusive while strictly bracketing 0.7!
    let r_cap = gfork_prism::prism_reach(m, tg[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-6, max_iters: 40, use_ovi: true, cmp: .CmpGe, threshold: 0.69 });
    assert(r_cap.verdict == .Inconclusive);
    assert(r_cap.p_lo <= 0.7 && r_cap.p_hi >= 0.7);

    // Sufficient budget with OVI certifies [lo, hi] around 0.7 and decides >= 0.699 (Pass) & >= 0.701 (Fail)!
    let r_ok = gfork_prism::prism_reach(m, tg[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-5, max_iters: 250000, use_ovi: true, cmp: .CmpGe, threshold: 0.699 });
    assert(r_ok.verdict == .Pass && r_ok.p_lo <= 0.7 && r_ok.p_hi >= 0.7);

    let r_fail = gfork_prism::prism_reach(m, tg[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-5, max_iters: 250000, use_ovi: true, cmp: .CmpGe, threshold: 0.701 });
    assert(r_fail.verdict == .Fail && r_fail.p_lo <= 0.7 && r_fail.p_hi >= 0.7);
    print("  [3/8] Slow-mixing chain (p=1e-4) + fail-closed Inconclusive gate: PASS");
}

// ---- [4/8] Exact Analytical IMDP Simplex Extremes + Non-Graph-Preserving IMDP + Conformal ----
fn test_analytical_imdp_and_conformal() {
    // s0 -> { s1(Target): [0.2, 0.5], s2(Mid): [0.2, 0.5], s3(Sink): [0.2, 0.5] }
    // s2(Mid) -> 0.6*Target + 0.4*Sink
    // Exact min_nature = 0.2*1.0 + 0.3*0.6 + 0.5*0.0 = 0.38
    // Exact max_nature = 0.5*1.0 + 0.3*0.6 + 0.2*0.0 = 0.68
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);
    gfork_prism::mdp_begin_state(m);
    let d0: u32[3] = [1, 2, 3];
    let lo0: f64[3] = [0.2, 0.2, 0.2];
    let hi0: f64[3] = [0.5, 0.5, 0.5];
    gfork_prism::mdp_add_choice_imdp(m, 0, d0[..], lo0[..], hi0[..]);
    gfork_prism::mdp_begin_state(m);
    let d1: u32[1] = [1];
    let p1: f64[1] = [1.0];
    gfork_prism::mdp_add_choice_exact(m, 0, d1[..], p1[..]);
    gfork_prism::mdp_begin_state(m);
    let d2: u32[2] = [1, 3];
    let p2: f64[2] = [0.6, 0.4];
    gfork_prism::mdp_add_choice_exact(m, 0, d2[..], p2[..]);
    gfork_prism::mdp_begin_state(m);
    let d3: u32[1] = [3];
    gfork_prism::mdp_add_choice_exact(m, 0, d3[..], p1[..]);
    gfork_prism::mdp_finalize(m);
    assert(gfork_prism::mdp_validate(m) && !m.is_exact);

    let tg: u8[4] = [0, 1, 0, 0];
    let r_pess = gfork_prism::prism_reach(m, tg[..], .PminPess, gfork_prism::PrismConfig { eps: 1e-10, max_iters: 1000 });
    assert(r_pess.p_lo <= 0.38 && r_pess.p_hi >= 0.38 && (r_pess.p_hi - r_pess.p_lo) <= 1e-9);
    let r_opt = gfork_prism::prism_reach(m, tg[..], .PmaxOpt, gfork_prism::PrismConfig { eps: 1e-10, max_iters: 1000 });
    assert(r_opt.p_lo <= 0.68 && r_opt.p_hi >= 0.68 && (r_opt.p_hi - r_opt.p_lo) <= 1e-9);

    // Non-graph-preserving IMDP: edge to Target has lo=0.0, hi=0.5 (nature can turn it OFF!)
    var m_ngp = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp, 2, 1);
    gfork_prism::mdp_begin_state(m_ngp);
    let nd0: u32[2] = [0, 1];
    let nlo: f64[2] = [0.5, 0.0];
    let nhi: f64[2] = [1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_ngp, 0, nd0[..], nlo[..], nhi[..]);
    gfork_prism::mdp_begin_state(m_ngp);
    let nd1: u32[1] = [1];
    gfork_prism::mdp_add_choice_exact(m_ngp, 0, nd1[..], p1[..]);
    gfork_prism::mdp_finalize(m_ngp);
    let ntg: u8[2] = [0, 1];
    let r_ngp_min = gfork_prism::prism_reach(m_ngp, ntg[..], .PminPess, gfork_prism::PrismConfig { eps: 1e-8, max_iters: 1000 });
    assert(r_ngp_min.p_lo == 0.0 && r_ngp_min.p_hi == 0.0);
    let r_ngp_max = gfork_prism::prism_reach(m_ngp, ntg[..], .PmaxOpt, gfork_prism::PrismConfig { eps: 1e-8, max_iters: 1000 });
    assert(r_ngp_max.p_lo >= 0.999999 && r_ngp_max.p_hi == 1.0);

    // Conformal Hoeffding interval soundness
    let civ = gfork_prism::conformal_prob_interval(950, 1000, 0.01);
    assert(gfork_prism::prob_iv_valid(civ));
    assert(civ.lo < 0.95 && civ.hi > 0.95 && civ.lo > 0.85 && civ.hi <= 1.0);
    // Invalid input fails closed to [0, 1]
    let bad_civ = gfork_prism::conformal_prob_interval(0, 0, 0.05);
    assert(bad_civ.lo == 0.0 && bad_civ.hi == 1.0);
    print("  [4/8] Exact analytical IMDP (0.38 / 0.68) + non-graph-preserving + Conformal: PASS");
}

// ---- [5/8] G3 TLA+ CSR Bridge + G4 `spec::Emitter` Weighted Bridge ----
struct MiniCoin {
    step: i32 = 0, // 0=start, 1=win, 2=lose
}

fn mini_coin_step(s: const MiniCoin&, em: spec::Emitter<MiniCoin>&) {
    if s.step == 0 {
        // Act 0 (safe): 3:1 win:lose (P=0.75); Act 1 (risky): 1:3 win:lose (P=0.25)
        spec::emit_weighted(em, 0, MiniCoin { step: 1 }, 3.0);
        spec::emit_weighted(em, 0, MiniCoin { step: 2 }, 1.0);
        spec::emit_weighted(em, 1, MiniCoin { step: 1 }, 1.0);
        spec::emit_weighted(em, 1, MiniCoin { step: 2 }, 3.0);
    } else {
        spec::emit(em, 0, s);
    }
}

fn mini_coin_target(s: const MiniCoin&) -> bool {
    return s.step == 1;
}

fn test_g3_and_g4_bridges() {
    // G3 TLA+ flat CSR with two actions at s0: act 0 (w 1,3 -> s1,s2), act 1 (w 3,1 -> s1,s2); s1 & s2 deadlocks!
    let g_off: i64[4] = [0, 4, 4, 4];
    let g_dst: u32[4] = [1, 2, 1, 2];
    let e_act: i32[4] = [0, 0, 1, 1];
    let e_w: f64[4] = [1.0, 3.0, 3.0, 1.0];
    var m_tla = gfork_prism::MdpGraph {};
    assert(gfork_prism::build_mdp_from_tla_csr(3, 1, g_off[..], g_dst[..], e_act[..], e_w[..], m_tla));
    let tg: u8[3] = [0, 1, 0];
    let rt_max = gfork_prism::prism_reach(m_tla, tg[..], .PmaxOpt, gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500 });
    let rt_min = gfork_prism::prism_reach(m_tla, tg[..], .PminPess, gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500 });
    assert(rt_max.p_lo <= 0.75 && rt_max.p_hi >= 0.75 && (rt_max.p_hi - rt_max.p_lo) <= 1e-8);
    assert(rt_min.p_lo <= 0.25 && rt_min.p_hi >= 0.25 && (rt_min.p_hi - rt_min.p_lo) <= 1e-8);

    // G4 `spec::Emitter<M>` default zero-alloc path check
    var em_plain = spec::Emitter<MiniCoin> {};
    spec::emit(em_plain, 0, MiniCoin { step: 1 });
    assert(em_plain.weights.len == 0 && spec::edge_weight(em_plain, 0) == 1.0);

    // G4 weighted bridge via `build_mdp_from_spec`
    let inits: MiniCoin[1] = [MiniCoin { step: 0 }];
    var m_spec = gfork_prism::MdpGraph {};
    var tg_spec: u8[>..] = [];
    let n_st, ok_sp = gfork_prism::build_mdp_from_spec(
        inits[..], 64, m_spec, tg_spec, mini_coin_step, mini_coin_target);
    assert(ok_sp && n_st == 3);
    let rs_max = gfork_prism::prism_reach(m_spec, tg_spec[..], .PmaxOpt, gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500 });
    let rs_min = gfork_prism::prism_reach(m_spec, tg_spec[..], .PminPess, gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500 });
    assert(rs_max.p_lo <= 0.75 && rs_max.p_hi >= 0.75);
    assert(rs_min.p_lo <= 0.25 && rs_min.p_hi >= 0.25);

    // 95/5 1-line `prism_check_spec` wrapper (default `max_states = 65536` and default `PrismConfig`)
    let r1l = gfork_prism::prism_check_spec(inits[..], gfork_prism::PrismMode.PmaxOpt, mini_coin_step, mini_coin_target);
    assert(r1l.verdict == .Pass && r1l.p_lo <= 0.75 && r1l.p_hi >= 0.75);
    let r1l_cfg = gfork_prism::prism_check_spec_cfg(
        inits[..], gfork_prism::PrismMode.PminPess,
        gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500, cmp: .CmpGe, threshold: 0.24 },
        64, mini_coin_step, mini_coin_target);
    assert(r1l_cfg.verdict == .Pass && r1l_cfg.p_lo <= 0.25 && r1l_cfg.p_hi >= 0.25);
    print("  [5/8] G3 TLA+ CSR bridge + G4 spec::Emitter weighted bridge: PASS");
}

// ---- [6/8] Dogfood #1: `gfork_stream` Bounded-Retry Lease IMDP (Tail Risk <= 1e-6) ----
fn test_dogfood_gfork_stream_lease_imdp() {
    // States: 0..7 = retry attempt r (Ready/Leased), 8 = Acked, 9 = Dlq (exhausted after 8 failures).
    // Each attempt has two nondeterministic actions:
    //   act 0 (standard lease):  expiry/drop in [0.05, 0.12], ack in [0.88, 0.95]
    //   act 1 (extended lease):  expiry/drop in [0.02, 0.08], ack in [0.92, 0.98]
    // Even under WORST-CASE policy (act 0) AND WORST-CASE Conformal nature (0.12 expiry):
    //   Pmax(<> Dlq) = 0.12^8 = 4.2998e-8 <= 1e-6,  Pmin(<> Acked) >= 1 - 1e-6!
    let retries: i64 = 8;
    let ack_s: u32 = 8;
    let dlq_s: u32 = 9;
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 10, 1);

    for r in 0..retries {
        gfork_prism::mdp_begin_state(m);
        let fail_dst: u32 = if r + 1 < retries { (r + 1) as! u32 } else { dlq_s };
        let dsts: u32[2] = [ack_s, fail_dst];
        let lo_std: f64[2] = [0.88, 0.05];
        let hi_std: f64[2] = [0.95, 0.12];
        let lo_ext: f64[2] = [0.92, 0.02];
        let hi_ext: f64[2] = [0.98, 0.08];
        gfork_prism::mdp_add_choice_imdp(m, 0, dsts[..], lo_std[..], hi_std[..]);
        gfork_prism::mdp_add_choice_imdp(m, 1, dsts[..], lo_ext[..], hi_ext[..]);
    }
    // Absorbing Acked (8) and Dlq (9)
    let p1: f64[1] = [1.0];
    gfork_prism::mdp_begin_state(m);
    let d8: u32[1] = [8];
    gfork_prism::mdp_add_choice_exact(m, 0, d8[..], p1[..]);
    gfork_prism::mdp_begin_state(m);
    let d9: u32[1] = [9];
    gfork_prism::mdp_add_choice_exact(m, 0, d9[..], p1[..]);
    gfork_prism::mdp_finalize(m);
    assert(gfork_prism::mdp_validate(m));

    var tg_ack: u8[10] = [0; 10];
    tg_ack[8] = 1;
    let r_ack = gfork_prism::prism_reach(m, tg_ack[..], .PminPess,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 1000, use_ovi: true, cmp: .CmpGe, threshold: 0.999999 });
    assert(r_ack.verdict == .Pass && r_ack.p_lo >= 0.999999);

    var tg_dlq: u8[10] = [0; 10];
    tg_dlq[9] = 1;
    let r_dlq = gfork_prism::prism_reach(m, tg_dlq[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-11, max_iters: 1000, use_ovi: true, cmp: .CmpLe, threshold: 1e-6 });
    assert(r_dlq.verdict == .Pass && r_dlq.p_hi <= 1e-6 && r_dlq.p_lo > 0.0);
    print("  [6/8] Dogfood #1 gfork_stream bounded-retry lease IMDP (tail risk <= 1e-6): PASS");
}

// ---- [7/8] Dogfood #2: `gfork_vsr` Election Backoff & Quorum Commit Bounded IMDP (<= 20 Ticks) ----
fn test_dogfood_gfork_vsr_quorum_imdp() {
    // 4-state VSR protocol IMDP per tick:
    //   0 = Election (randomized backoff resolves leader with p in [0.80, 0.90] / [0.85, 0.94], else stays 0)
    //   1 = Prepare  (quorum acks arrive with p in [0.90, 0.96], drop/view-change to 0 in [0.04, 0.10])
    //   2 = Committed (target absorbing)
    //   3 = Halted (double-LSE unrecoverable fault; probability per prepare tick in [0.0, 1e-9])
    // Under horizon K = 20 ticks, certify PminPess(<> <= 20 Committed) >= 1 - 1e-6!
    var m = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m, 4, 1);

    // s=0 (Election): two nondeterministic backoff profiles (leader resolved in [0.80, 0.90] / [0.85, 0.94])
    gfork_prism::mdp_begin_state(m);
    let e_dst: u32[2] = [0, 1];
    let e_lo0: f64[2] = [0.10, 0.80];
    let e_hi0: f64[2] = [0.20, 0.90];
    let e_lo1: f64[2] = [0.06, 0.85];
    let e_hi1: f64[2] = [0.15, 0.94];
    gfork_prism::mdp_add_choice_imdp(m, 0, e_dst[..], e_lo0[..], e_hi0[..]);
    gfork_prism::mdp_add_choice_imdp(m, 1, e_dst[..], e_lo1[..], e_hi1[..]);

    // s=1 (Prepare): commit in [0.90, 0.96], retry/view-change to 0 in [0.04, 0.10], halt in [0.0, 1e-9]
    gfork_prism::mdp_begin_state(m);
    let pr_dst: u32[3] = [2, 0, 3];
    let pr_lo: f64[3] = [0.90, 0.04, 0.0];
    let pr_hi: f64[3] = [0.96, 0.10, 1e-9];
    gfork_prism::mdp_add_choice_imdp(m, 0, pr_dst[..], pr_lo[..], pr_hi[..]);

    // s=2 (Committed), s=3 (Halted) absorbing
    let p1: f64[1] = [1.0];
    gfork_prism::mdp_begin_state(m);
    let d2: u32[1] = [2];
    gfork_prism::mdp_add_choice_exact(m, 0, d2[..], p1[..]);
    gfork_prism::mdp_begin_state(m);
    let d3: u32[1] = [3];
    gfork_prism::mdp_add_choice_exact(m, 0, d3[..], p1[..]);
    gfork_prism::mdp_finalize(m);
    assert(gfork_prism::mdp_validate(m));

    let tg_commit: u8[4] = [0, 0, 1, 0];
    let r20 = gfork_prism::prism_bounded_reach(m, tg_commit[..], 20, .PminPess, .CmpGe, 0.999999);
    assert(r20.verdict == .Pass && r20.p_lo >= 0.999999 && r20.p_lo <= r20.p_hi);

    // Bounded horizon K = 1 cannot reach Committed (needs >= 2 ticks: 0 -> 1 -> 2) -> exact 0.0!
    let r1 = gfork_prism::prism_bounded_reach(m, tg_commit[..], 1, .PmaxOpt, .CmpLe, 0.0);
    assert(r1.verdict == .Pass && r1.p_lo == 0.0 && r1.p_hi == 0.0);

    // Unbounded PmaxOpt(<> Halted) <= 1e-6 (even under worst-case nature!)
    let tg_halt: u8[4] = [0, 0, 0, 1];
    let r_halt = gfork_prism::prism_reach(m, tg_halt[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-11, max_iters: 2000, use_ovi: true, cmp: .CmpLe, threshold: 1e-6 });
    assert(r_halt.verdict == .Pass && r_halt.p_hi <= 1e-6);
    print("  [7/8] Dogfood #2 gfork_vsr randomized election/quorum IMDP (<= 20 ticks >= 1-1e-6): PASS");
}

// ---- [8/8] Round-1 Soundness Regressions (Abel Boundaries, Non-Graph-Preserving IMDP, k=40 Heapsort, Validator) ----
fn test_round1_soundness_regressions() {
    var scratch: i64[>..] = [];

    // 1) Abel max_p upper bound (k=5, lo=[0;5], hi=[0.0625*4, 1.0], v=[1;5]): exact=1.0, upper bound MUST be >= 1.0
    var m_a1 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_a1, 5, 1);
    gfork_prism::mdp_begin_state(m_a1);
    let d5: u32[5] = [0, 1, 2, 3, 4];
    let lo5: f64[5] = [0.0, 0.0, 0.0, 0.0, 0.0];
    let hi5: f64[5] = [0.0625, 0.0625, 0.0625, 0.0625, 1.0];
    gfork_prism::mdp_add_choice_imdp(m_a1, 0, d5[..], lo5[..], hi5[..]);
    let p1: f64[1] = [1.0];
    for s in 1..5 {
        gfork_prism::mdp_begin_state(m_a1);
        let ds: u32[1] = [s as! u32];
        gfork_prism::mdp_add_choice_exact(m_a1, 0, ds[..], p1[..]);
    }
    gfork_prism::mdp_finalize(m_a1);
    let v5: f64[5] = [1.0, 1.0, 1.0, 1.0, 1.0];
    let a1_up = gfork_prism::imdp_choice_eval(m_a1, 0, v5[..], true, true, scratch);
    let a1_dn = gfork_prism::imdp_choice_eval(m_a1, 0, v5[..], true, false, scratch);
    assert(a1_up == 1.0 && a1_dn <= 1.0 && a1_dn >= 0.999999999999);

    // 2) Abel max_p lower bound (k=6, lo=[0;6], hi=[0.0625*4, 1.0, 0.5], v=[0.5*5, 0.0]): exact=0.5, lo <= 0.5 <= hi
    var m_a2 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_a2, 6, 1);
    gfork_prism::mdp_begin_state(m_a2);
    let d6: u32[6] = [0, 1, 2, 3, 4, 5];
    let lo6: f64[6] = [0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let hi6: f64[6] = [0.0625, 0.0625, 0.0625, 0.0625, 1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_a2, 0, d6[..], lo6[..], hi6[..]);
    for s in 1..6 {
        gfork_prism::mdp_begin_state(m_a2);
        let ds: u32[1] = [s as! u32];
        gfork_prism::mdp_add_choice_exact(m_a2, 0, ds[..], p1[..]);
    }
    gfork_prism::mdp_finalize(m_a2);
    let v6: f64[6] = [0.5, 0.5, 0.5, 0.5, 0.5, 0.0];
    let a2_dn = gfork_prism::imdp_choice_eval(m_a2, 0, v6[..], true, false, scratch);
    let a2_up = gfork_prism::imdp_choice_eval(m_a2, 0, v6[..], true, true, scratch);
    assert(a2_dn <= 0.5 && a2_up >= 0.5 && (a2_up - a2_dn) <= 1e-12);

    // 3) Abel min_p boundary closures (both round_up=true and round_up=false with non-dyadic lo/hi)
    var m_a3 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_a3, 3, 1);
    gfork_prism::mdp_begin_state(m_a3);
    let d3: u32[3] = [0, 1, 2];
    let lo3: f64[3] = [0.1, 0.1, 0.1];
    let hi3: f64[3] = [0.7, 0.7, 0.7];
    gfork_prism::mdp_add_choice_imdp(m_a3, 0, d3[..], lo3[..], hi3[..]);
    for s in 1..3 {
        gfork_prism::mdp_begin_state(m_a3);
        let ds: u32[1] = [s as! u32];
        gfork_prism::mdp_add_choice_exact(m_a3, 0, ds[..], p1[..]);
    }
    gfork_prism::mdp_finalize(m_a3);
    let v3_eq: f64[3] = [0.7, 0.7, 0.7];
    let m3_dn = gfork_prism::imdp_choice_eval(m_a3, 0, v3_eq[..], false, false, scratch);
    let m3_up = gfork_prism::imdp_choice_eval(m_a3, 0, v3_eq[..], false, true, scratch);
    assert(m3_dn <= 0.7 && m3_up >= 0.7 && (m3_up - m3_dn) <= 1e-12);
    let v3_mix: f64[3] = [0.0, 0.3, 1.0]; // exact min_p = 0.7*0 + 0.2*0.3 + 0.1*1.0 = 0.16
    let m3m_dn = gfork_prism::imdp_choice_eval(m_a3, 0, v3_mix[..], false, false, scratch);
    let m3m_up = gfork_prism::imdp_choice_eval(m_a3, 0, v3_mix[..], false, true, scratch);
    assert(m3m_dn <= 0.16 && m3m_up >= 0.16 && (m3m_up - m3m_dn) <= 1e-12);

    // 4) Non-graph-preserving PminPess: s0 -> Target:[0,0.6], Sink:[0,0.6] => exact 0.4 (NOT 0.0!)
    var m_ngp1 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp1, 3, 1);
    gfork_prism::mdp_begin_state(m_ngp1);
    let nd1: u32[2] = [1, 2];
    let nlo1: f64[2] = [0.0, 0.0];
    let nhi1: f64[2] = [0.6, 0.6];
    gfork_prism::mdp_add_choice_imdp(m_ngp1, 0, nd1[..], nlo1[..], nhi1[..]);
    gfork_prism::mdp_begin_state(m_ngp1);
    let t1d: u32[1] = [1];
    gfork_prism::mdp_add_choice_exact(m_ngp1, 0, t1d[..], p1[..]);
    gfork_prism::mdp_begin_state(m_ngp1);
    let t2d: u32[1] = [2];
    gfork_prism::mdp_add_choice_exact(m_ngp1, 0, t2d[..], p1[..]);
    gfork_prism::mdp_finalize(m_ngp1);
    let tg_ngp1: u8[3] = [0, 1, 0];
    let r_ngp1 = gfork_prism::prism_reach(m_ngp1, tg_ngp1[..], .PminPess,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 500 });
    assert(r_ngp1.p_lo <= 0.4 && r_ngp1.p_hi >= 0.4 && (r_ngp1.p_hi - r_ngp1.p_lo) <= 1e-9);

    // 5) Non-graph-preserving PmaxPess with fake MEC under hi>0:
    //    (a) s0 -> s0:[0.5,1.0], s1:[0.0,0.5]; s1 -> act0: s0:[1,1] | act1: s2(Target):[1,1].
    //        Exact PmaxPess(s0) = 0.0 (caught by strict_lo compute_s0).
    //    (b) Add s0 act1 -> 0.1*Target + 0.9*Sink so s0 is NOT in S_0: exact PmaxPess(s0) = 0.1.
    //        Unsound MEC collapse on non-graph-preserving IMDP would merge {0,1} -> falsely return 1.0!
    var m_ngp2 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp2, 3, 1);
    gfork_prism::mdp_begin_state(m_ngp2);
    let nd2: u32[2] = [0, 1];
    let nlo2: f64[2] = [0.5, 0.0];
    let nhi2: f64[2] = [1.0, 0.5];
    gfork_prism::mdp_add_choice_imdp(m_ngp2, 0, nd2[..], nlo2[..], nhi2[..]);
    gfork_prism::mdp_begin_state(m_ngp2);
    let s1_a0: u32[1] = [0];
    let s1_a1: u32[1] = [2];
    gfork_prism::mdp_add_choice_exact(m_ngp2, 0, s1_a0[..], p1[..]);
    gfork_prism::mdp_add_choice_exact(m_ngp2, 1, s1_a1[..], p1[..]);
    gfork_prism::mdp_begin_state(m_ngp2);
    gfork_prism::mdp_add_choice_exact(m_ngp2, 0, s1_a1[..], p1[..]);
    gfork_prism::mdp_finalize(m_ngp2);
    let tg_ngp2: u8[3] = [0, 0, 1];
    let r_ngp2 = gfork_prism::prism_reach(m_ngp2, tg_ngp2[..], .PmaxPess,
        gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500 });
    assert(r_ngp2.mecs_collapsed == 0 && r_ngp2.p_lo == 0.0 && r_ngp2.p_hi == 0.0);

    var m_ngp3 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_ngp3, 4, 1);
    gfork_prism::mdp_begin_state(m_ngp3);
    gfork_prism::mdp_add_choice_imdp(m_ngp3, 0, nd2[..], nlo2[..], nhi2[..]);
    let s0_esc_d: u32[2] = [2, 3];
    let s0_esc_p: f64[2] = [0.1, 0.9];
    gfork_prism::mdp_add_choice_exact(m_ngp3, 1, s0_esc_d[..], s0_esc_p[..]);
    gfork_prism::mdp_begin_state(m_ngp3);
    gfork_prism::mdp_add_choice_exact(m_ngp3, 0, s1_a0[..], p1[..]);
    gfork_prism::mdp_add_choice_exact(m_ngp3, 1, s1_a1[..], p1[..]);
    gfork_prism::mdp_begin_state(m_ngp3);
    gfork_prism::mdp_add_choice_exact(m_ngp3, 0, s1_a1[..], p1[..]);
    gfork_prism::mdp_begin_state(m_ngp3);
    let s3_self: u32[1] = [3];
    gfork_prism::mdp_add_choice_exact(m_ngp3, 0, s3_self[..], p1[..]);
    gfork_prism::mdp_finalize(m_ngp3);
    let tg_ngp3: u8[4] = [0, 0, 1, 0];
    let r_ngp3 = gfork_prism::prism_reach(m_ngp3, tg_ngp3[..], .PmaxPess,
        gfork_prism::PrismConfig { eps: 1e-9, max_iters: 500, cmp: .CmpGe, threshold: 0.5 });
    assert(r_ngp3.mecs_collapsed == 0 && r_ngp3.p_lo >= 0.099999 && r_ngp3.p_lo <= 0.1 &&
           r_ngp3.p_hi >= 0.1 && r_ngp3.verdict != .Pass);

    // 6) Duplicate-edge outward weight merging in mdp_from_flat_edges (5x 0.1 to Target + 5x 0.1 to Sink)
    let f_off: i64[4] = [0, 10, 10, 10];
    let f_dst: u32[10] = [1, 2, 1, 2, 1, 2, 1, 2, 1, 2];
    let f_act: i32[10] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let f_w: f64[10] = [0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1, 0.1];
    var m_dup = gfork_prism::MdpGraph {};
    assert(gfork_prism::mdp_from_flat_edges(3, 1, f_off[..], f_dst[..], f_act[..], f_w[..], m_dup));
    let r_dup_min = gfork_prism::prism_reach(m_dup, tg_ngp1[..], .PminPess,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 200 });
    let r_dup_max = gfork_prism::prism_reach(m_dup, tg_ngp1[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 200 });
    assert(r_dup_min.p_lo <= 0.5 && r_dup_max.p_hi >= 0.5 && (r_dup_max.p_hi - r_dup_min.p_lo) <= 1e-9);

    // 7) Subnormal alpha in conformal_prob_interval -> fail-closed [0, 1]; n > 2^53 -> valid outward-rounded bracket
    let c_sub = gfork_prism::conformal_prob_interval(5, 10, 1e-315);
    assert(c_sub.lo == 0.0 && c_sub.hi == 1.0);
    let c_huge = gfork_prism::conformal_prob_interval(1, 9007199254740993, 0.05);
    assert(gfork_prism::prob_iv_valid(c_huge) && c_huge.lo == 0.0 && c_huge.hi > 0.0 && c_huge.hi < 1e-6);

    // 8) Wide branching k = 40 exercising heapsort (`sift_down_choice`) in both max_p and min_p
    var m_w = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_w, 40, 1);
    gfork_prism::mdp_begin_state(m_w);
    var wd: u32[>..] = [];
    var wlo: f64[>..] = [];
    var whi: f64[>..] = [];
    var wv: f64[>..] = [];
    for i in 0..40 {
        wd.push(i as! u32);
        wlo.push(0.01);
        whi.push(0.05);
        // Scrambled values: 20 edges at 1.0, 20 edges at 0.0
        wv.push(if (i % 2) == 0 { 1.0 } else { 0.0 });
    }
    gfork_prism::mdp_add_choice_imdp(m_w, 0, wd[..], wlo[..], whi[..]);
    for s in 1..40 {
        gfork_prism::mdp_begin_state(m_w);
        let ds: u32[1] = [s as! u32];
        gfork_prism::mdp_add_choice_exact(m_w, 0, ds[..], p1[..]);
    }
    gfork_prism::mdp_finalize(m_w);
    // Exact max_p: 20*0.01 (on v=0) + 0.80 (on v=1, since 20*0.05 = 1.0 >= 0.80) => 0.80
    // Exact min_p: 20*0.01 (on v=1) + 0.80 (on v=0) => 0.20
    let w_max_dn = gfork_prism::imdp_choice_eval(m_w, 0, wv[..], true, false, scratch);
    let w_max_up = gfork_prism::imdp_choice_eval(m_w, 0, wv[..], true, true, scratch);
    let w_min_dn = gfork_prism::imdp_choice_eval(m_w, 0, wv[..], false, false, scratch);
    let w_min_up = gfork_prism::imdp_choice_eval(m_w, 0, wv[..], false, true, scratch);
    assert(w_max_dn <= 0.8 && w_max_up >= 0.8 && (w_max_up - w_max_dn) <= 1e-11);
    assert(w_min_dn <= 0.2 && w_min_up >= 0.2 && (w_min_up - w_min_dn) <= 1e-11);

    // 9) mdp_validate rejects 0-choice deadlock state and inconsistent is_exact=true with lo!=hi
    var m_bad1 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_bad1, 1, 1);
    gfork_prism::mdp_begin_state(m_bad1);
    gfork_prism::mdp_finalize(m_bad1);
    assert(!gfork_prism::mdp_validate(m_bad1));

    var m_bad2 = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_bad2, 2, 1);
    gfork_prism::mdp_begin_state(m_bad2);
    gfork_prism::mdp_add_choice_imdp(m_bad2, 0, nd2[..], nlo2[..], nhi2[..]);
    gfork_prism::mdp_begin_state(m_bad2);
    gfork_prism::mdp_add_choice_exact(m_bad2, 0, t1d[..], p1[..]);
    gfork_prism::mdp_finalize(m_bad2);
    m_bad2.is_exact = true;
    assert(!gfork_prism::mdp_validate(m_bad2));

    // 10) PminOpt mode + n_init > 1 init_bracket (s0 -> 0.8*Target + 0.2*Sink; s1 -> 0.4*Target + 0.6*Sink)
    var m_mi = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_mi, 4, 2);
    let mi_d: u32[2] = [2, 3];
    let mi_lo0: f64[2] = [0.6, 0.2];
    let mi_hi0: f64[2] = [0.8, 0.4];
    let mi_lo1: f64[2] = [0.2, 0.6];
    let mi_hi1: f64[2] = [0.4, 0.8];
    gfork_prism::mdp_begin_state(m_mi);
    gfork_prism::mdp_add_choice_imdp(m_mi, 0, mi_d[..], mi_lo0[..], mi_hi0[..]);
    gfork_prism::mdp_begin_state(m_mi);
    gfork_prism::mdp_add_choice_imdp(m_mi, 0, mi_d[..], mi_lo1[..], mi_hi1[..]);
    gfork_prism::mdp_begin_state(m_mi);
    let mi_t: u32[1] = [2];
    gfork_prism::mdp_add_choice_exact(m_mi, 0, mi_t[..], p1[..]);
    gfork_prism::mdp_begin_state(m_mi);
    let mi_s: u32[1] = [3];
    gfork_prism::mdp_add_choice_exact(m_mi, 0, mi_s[..], p1[..]);
    gfork_prism::mdp_finalize(m_mi);
    let tg_mi: u8[4] = [0, 0, 1, 0];
    // PminOpt takes min over init states {0, 1} of max_nature => min(0.8, 0.4) = 0.4
    let r_pminopt = gfork_prism::prism_reach(m_mi, tg_mi[..], .PminOpt,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 200 });
    assert(r_pminopt.p_lo <= 0.4 && r_pminopt.p_hi >= 0.4 && (r_pminopt.p_hi - r_pminopt.p_lo) <= 1e-9);
    // PmaxOpt takes max over init states {0, 1} => max(0.8, 0.4) = 0.8
    let r_pmax_mi = gfork_prism::prism_reach(m_mi, tg_mi[..], .PmaxOpt,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 200 });
    assert(r_pmax_mi.p_lo <= 0.8 && r_pmax_mi.p_hi >= 0.8 && (r_pmax_mi.p_hi - r_pmax_mi.p_lo) <= 1e-9);

    // 11) Delayed multi-edge same-choice activation in compute_s0 (strict_lo_reach=true):
    //     s0 -> s1:[0, 0.4], s2(Target):[0, 0.4], s3(Sink):[0, 0.6]; s1 -> s2:[1, 1].
    //     Step 1: s2 in can_reach; outside hi = 0.4 + 0.6 = 1.0 (not forced yet!).
    //     Step 2: s1 enters can_reach; outside hi = 0.6 < 1.0 => NOW s0 is forced! Exact PminPess(s0) = 0.4.
    var m_del = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(m_del, 4, 1);
    gfork_prism::mdp_begin_state(m_del);
    let del_d: u32[3] = [1, 2, 3];
    let del_lo: f64[3] = [0.0, 0.0, 0.0];
    let del_hi: f64[3] = [0.4, 0.4, 0.6];
    gfork_prism::mdp_add_choice_imdp(m_del, 0, del_d[..], del_lo[..], del_hi[..]);
    gfork_prism::mdp_begin_state(m_del);
    gfork_prism::mdp_add_choice_exact(m_del, 0, mi_t[..], p1[..]);
    gfork_prism::mdp_begin_state(m_del);
    gfork_prism::mdp_add_choice_exact(m_del, 0, mi_t[..], p1[..]);
    gfork_prism::mdp_begin_state(m_del);
    gfork_prism::mdp_add_choice_exact(m_del, 0, mi_s[..], p1[..]);
    gfork_prism::mdp_finalize(m_del);
    let r_del = gfork_prism::prism_reach(m_del, tg_mi[..], .PminPess,
        gfork_prism::PrismConfig { eps: 1e-10, max_iters: 200 });
    assert(r_del.p_lo <= 0.4 && r_del.p_hi >= 0.4 && (r_del.p_hi - r_del.p_lo) <= 1e-9);

    // 12) Mixed spec::emit + spec::emit_weighted + spec::emit weight alignment & max_states truncation
    var em_mix = spec::Emitter<MiniCoin> {};
    spec::emit(em_mix, 0, MiniCoin { step: 0 });
    spec::emit_weighted(em_mix, 0, MiniCoin { step: 1 }, 2.5);
    spec::emit(em_mix, 0, MiniCoin { step: 2 });
    assert(em_mix.weights.len == 3 && spec::edge_weight(em_mix, 0) == 1.0 &&
           spec::edge_weight(em_mix, 1) == 2.5 && spec::edge_weight(em_mix, 2) == 1.0);
    let inits_trunc: MiniCoin[1] = [MiniCoin { step: 0 }];
    var m_tr = gfork_prism::MdpGraph {};
    var tg_tr: u8[>..] = [];
    let _, ok_tr = gfork_prism::build_mdp_from_spec(
        inits_trunc[..], 2, m_tr, tg_tr, mini_coin_step, mini_coin_target);
    assert(!ok_tr);

    // 13) mdp_from_flat_edges negative weight & 1e308 overflow rejection + div_dn negative dividend soundness
    let bad_off: i64[3] = [0, 2, 2];
    let bad_dst: u32[2] = [0, 1];
    let bad_act: i32[2] = [0, 0];
    let neg_w: f64[2] = [-1.0, 2.0];
    let ovf_w: f64[2] = [1e308, 1e308];
    var m_rej = gfork_prism::MdpGraph {};
    assert(!gfork_prism::mdp_from_flat_edges(2, 1, bad_off[..], bad_dst[..], bad_act[..], neg_w[..], m_rej));
    assert(!gfork_prism::mdp_from_flat_edges(2, 1, bad_off[..], bad_dst[..], bad_act[..], ovf_w[..], m_rej));
    assert(gfork_prism::div_dn(-1.0, 0.0) < 0.0);

    print("  [8/8] Round-1/2 soundness & edge-case regressions: PASS");
}

fn main() {
    print("Phase 40 Stage 40A Verification (`packages/gfork_prism/`):");
    test_interval_and_z3();
    test_cyclic_mdp_mec_ovi();
    test_slow_mixing_and_fail_closed();
    test_analytical_imdp_and_conformal();
    test_g3_and_g4_bridges();
    test_dogfood_gfork_stream_lease_imdp();
    test_dogfood_gfork_vsr_quorum_imdp();
    test_round1_soundness_regressions();
    print("phase40a_prism_verify: PASS (8/8)");
}
