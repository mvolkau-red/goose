// Stage 53B-VERIF-UNIFY Verification Suite:
//   1. `stdlib/linearize.goose`: unified `wing_gong_core` (`ctz(~m)`) vs brute-force `N <= 6` `N!` oracle
//      (120 random concurrent + indeterminate histories), multi-word `N = 80 > 64`, and constant-hash exactness
//   2. `packages/gfork_sm/verify.goose`: `flow_harness_bfs` (`spec::ExactStateSet` + shortest CEX trace)
//      + unified 128 B stack-bitmap `mv_bfs_core` (`n = 3..63`)
//   3. `packages/gfork_opt/{falsify,bandit,vopr_multiverse}` + `gfork_tla::qd_hunt` (0 `gpu_vopr` drag,
//      2->1 `FalsifyCampaign` -> `MapElites` delegation + hoisted `occ_scratch`)
//   4. `packages/gfork_prism/imdp` (`k = 1, 2, 5, 40` outward rounding) + `gfork_tla::imdp` O(V+E)
//      `build_imdp_from_dot` + `tla_imdp_policy_seed` -> `FalsifyCampaign` bridge
//   5. `packages/gfork_ledger` (64-transfer 16-ahead `PREFETCHW`) + `packages/gfork_search` 1-bit
//      `doc_live`/`doc_lex_live` `u64[>..]` bitmap across 200 docs (`4` words = 8x less RAM)

import std, os, fs, csr, linearize, gfork_sm, gfork_opt, gfork_prism, gfork_tla, gfork_ledger, gfork_search;

struct RegOp {
    is_write: bool = false,
    val:      i64  = 0,
}

pure fn reg_step(st: i64, op: RegOp) -> linearize::StepRes<i64, i64> {
    if op.is_write { return linearize::StepRes<i64, i64> { next: op.val, res: 0, ok: true }; }
    return linearize::StepRes<i64, i64> { next: st, res: st, ok: true };
}

pure fn eq_i64(a: i64, b: i64) -> bool = a == b;
pure fn hash_i64(s: i64) -> u64 = mix64(s as! u64);
pure fn zero_hash_i64(s: i64) -> u64 { let _ = s; return 0; }

fn mv_test_step(s: i64&, r: u64&, mask: u64) -> u32 {
    let _ = mask;
    r = mix64(r + 1);
    s += if (r & 1) == 0 { 1 } else { 0 };
    return s as! u32;
}
pure fn mv_test_margin(s: const i64&) -> f64 = 10 - s;
fn qd_test_step(s: i64&, arm: i64) -> bool { s += if arm == 0 { 2 } else { 1 }; return true; }
pure fn qd_test_margin(s: const i64&) -> f64 = 5 - s;
fn qd_test_feat(s: const i64&, f: f64[:]) { f[0] = s * 0.1; }

enum MiniPhase { Idle, Active }

struct MiniSm {
    x:     i64       = 0,
    phase: MiniPhase = MiniPhase.Idle,
}

fn main() {
    // ---- Test 1: `linearize` unified `wing_gong_core` (`ctz(~m)`) vs `N <= 6` `N!` oracle + `N = 80` ----
    {
        var rng: u64 = mix64(0x53B00123456789AB);
        var lin_cnt: i64 = 0;
        var nonlin_cnt: i64 = 0;
        var ord: i64[>..] = [];
        for trial in 0..120 {
            var h = linearize::History<RegOp, i64> {};
            rng = mix64(rng + 1);
            let n = 2 + ((rng % 5) as! i64); // 2..6 ops
            for i in 0..n {
                rng = mix64(rng + 1);
                let ct = (rng % 8) as! i64;
                rng = mix64(rng + 1);
                let rt = ct + ((rng % 5) as! i64);
                rng = mix64(rng + 1);
                let is_w = (rng & 1) == 0;
                rng = mix64(rng + 1);
                let v = (rng % 3) as! i64;
                rng = mix64(rng + 1);
                let indet = (rng % 6) == 0;
                if indet {
                    linearize::record_indeterminate(h, i, ct, RegOp { is_write: is_w, val: v }, 0);
                } else {
                    let res = if is_w { 0 } else { v };
                    linearize::record(h, i, ct, rt, RegOp { is_write: is_w, val: v }, res);
                }
            }
            let oracle = linearize::check_oracle_small(h, 0, reg_step, eq_i64);
            let r1 = linearize::check_bounded(h, 0, ord, 50000, reg_step, eq_i64, hash_i64);
            // Collision-hostile constant-0 hash MUST still agree 100% under `check_exact_bounded`!
            let r2 = linearize::check_exact_bounded(h, 0, ord, 50000, reg_step, eq_i64, zero_hash_i64, eq_i64);
            assert(!r1.budget_hit && !r2.budget_hit);
            assert(r1.linearizable == oracle && r2.linearizable == oracle);
            if oracle { lin_cnt += 1; } else { nonlin_cnt += 1; }
            let _ = trial;
        }
        assert(lin_cnt > 10 && nonlin_cnt > 10);

        // Multi-word `N = 80 > 64` history exercising word 0 & word 1 `ctz(~m)` jumps!
        var h80 = linearize::History<RegOp, i64> {};
        for i in 0..80 {
            let t = i * 2;
            if (i & 1) == 0 {
                linearize::record(h80, i % 4, t, t + 1, RegOp { is_write: true, val: i }, 0);
            } else {
                linearize::record(h80, i % 4, t, t + 1, RegOp { is_write: false, val: 0 }, i - 1);
            }
        }
        let r80 = linearize::check_bounded(h80, 0, ord, 10000, reg_step, eq_i64, hash_i64);
        assert(r80.linearizable && ord.len == 80 && ord[0] == 0 && ord[79] == 79);
        // Flip the final read in word 1 (`i = 79`) to a stale value -> MUST detect non-linearizability!
        h80.events[79].res = 12345;
        let r80_bad = linearize::check_bounded(h80, 0, ord, 10000, reg_step, eq_i64, hash_i64);
        assert(!r80_bad.linearizable && !r80_bad.budget_hit);
        // Exact word boundaries `n = 64` (bit 63) & `n = 256` (bit 255) + `collect_segment_finals` (`collect_all = true`)!
        var h64 = linearize::History<RegOp, i64> {};
        for i in 0..64 {
            let t = i * 2;
            if (i & 1) == 0 { linearize::record(h64, 0, t, t + 1, RegOp { is_write: true, val: i }, 0); }
            else { linearize::record(h64, 0, t, t + 1, RegOp { is_write: false, val: 0 }, i - 1); }
        }
        let r64 = linearize::check_bounded(h64, 0, ord, 10000, reg_step, eq_i64, hash_i64);
        assert(r64.linearizable && ord.len == 64 && ord[63] == 63);

        var h256 = linearize::History<RegOp, i64> {};
        for i in 0..256 {
            let t = i * 2;
            if (i & 1) == 0 { linearize::record(h256, 0, t, t + 1, RegOp { is_write: true, val: i }, 0); }
            else { linearize::record(h256, 0, t, t + 1, RegOp { is_write: false, val: 0 }, i - 1); }
        }
        let r256 = linearize::check_bounded(h256, 0, ord, 10000, reg_step, eq_i64, hash_i64);
        assert(r256.linearizable && ord.len == 256 && ord[255] == 255);

        // Concurrent writes segment exercising `collect_segment_finals` (`collect_all = true` -> 2 distinct final states `1` and `2`)!
        var hseg = linearize::History<RegOp, i64> {};
        linearize::record(hseg, 0, 0, 10, RegOp { is_write: true, val: 1 }, 0);
        linearize::record(hseg, 1, 0, 10, RegOp { is_write: true, val: 2 }, 0);
        let in0: i64[1] = [0];
        var finals: i64[>..] = [];
        let rseg = linearize::collect_segment_finals(hseg, in0[..], finals, 1000, reg_step, eq_i64, hash_i64, eq_i64);
        assert(rseg.linearizable && !rseg.budget_hit && finals.len == 2);
    }
    print("[53B-VERIF-UNIFY 1/5] linearize wing_gong_core ctz(~m) vs N<=6 oracle (120 trials), N=64/80/256 & finals PASS\n"); flush_stdout();

    // ---- Test 2: `gfork_sm/verify` `flow_harness_bfs` (`ExactStateSet` + enum + CEX trace) & unified `mv_bfs_core` ----
    {
        let r_ok = sm::flow_harness_bfs(MiniSm { x: 0, phase: MiniPhase.Idle }, 2, 1, 64) { cur, ci, acc =>
            if ci < 0 { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 0 && acc && cur.x < 3 {
                sm::HarnessStep<MiniSm> { next: MiniSm { x: cur.x + 1, phase: MiniPhase.Active }, status: sm::HARNESS_OK }
            }
            else if ci == 1 && cur.x > 0 {
                sm::HarnessStep<MiniSm> { next: MiniSm { x: cur.x - 1, phase: if cur.x == 1 { MiniPhase.Idle } else { MiniPhase.Active } }, status: sm::HARNESS_OK }
            }
            else { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(r_ok.ok && r_ok.states == 4 && r_ok.violations == 0 && r_ok.neuro_branches > 0 && !r_ok.truncated);

        // Exact-boundary `max_states` truncation check (`< 4` truncates; `== 4` completes!).
        let r_tr = sm::flow_harness_bfs(MiniSm { x: 0, phase: MiniPhase.Idle }, 2, 1, 3) { cur, ci, acc =>
            if ci < 0 { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 0 && acc && cur.x < 3 {
                sm::HarnessStep<MiniSm> { next: MiniSm { x: cur.x + 1, phase: MiniPhase.Active }, status: sm::HARNESS_OK }
            } else { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(!r_tr.ok && r_tr.truncated);

        // Depth-1 violation & Depth-3 violation CEX traces!
        let r_d1 = sm::flow_harness_bfs(MiniSm { x: 0, phase: MiniPhase.Idle }, 2, 0, 64) { cur, ci, _ =>
            if ci < 0 { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 1 { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_VIOLATION } }
            else { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(!r_d1.ok && r_d1.cex_len == 1 && !r_d1.cex_truncated && r_d1.cex_cmds[0] == 1);

        let r_bad = sm::flow_harness_bfs(MiniSm { x: 0, phase: MiniPhase.Idle }, 2, 0, 64) { cur, ci, _ =>
            if ci < 0 { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_OK } }
            else if ci == 0 {
                let nx = cur.x + 1;
                let st = if nx >= 3 { sm::HARNESS_VIOLATION } else { sm::HARNESS_OK };
                sm::HarnessStep<MiniSm> { next: MiniSm { x: nx, phase: MiniPhase.Active }, status: st }
            } else { sm::HarnessStep<MiniSm> { next: cur, status: sm::HARNESS_NOOP } }
        };
        assert(!r_bad.ok && r_bad.violations == 1 && r_bad.cex_len == 3 && !r_bad.cex_truncated &&
               r_bad.cex_cmds[0] == 0 && r_bad.cex_cmds[1] == 0 && r_bad.cex_cmds[2] == 0);

        // Unified 128 B stack-bitmap `mv_bfs_core` at `n = 6` and `n = 63` (safe + unsafe + depth > 16 `cex_truncated`)!
        let r6 = sm::verify_mixed_version_bfs(sm::MixedVerBfsConfig {
            n_replicas: 6, has_irreversible_v2: true, has_version_fence: true,
            fence_require_all: true, fence_blocks_rollback: true, ..
        });
        assert(r6.safe && r6.states_visited > 10);
        let c63 = sm::verify_mixed_version_refinement(sm::MixedVerBfsConfig {
            n_replicas: 63, has_irreversible_v2: true, has_version_fence: true,
            fence_require_all: true, fence_blocks_rollback: true, ..
        });
        assert(c63.safe && c63.states_visited > 200);
        let c63_bad = sm::verify_mixed_version_refinement(sm::MixedVerBfsConfig {
            n_replicas: 63, has_irreversible_v2: true, has_version_fence: false, ..
        });
        assert(!c63_bad.safe && c63_bad.violation_code == sm::MV_VIOL_V1_SEES_IRREV_V2);
        // Depth > 16 premature fence at `n = 63, fence_require_all = false` (quorum = 32 -> depth 33) sets `cex_truncated`!
        let r63_trunc = sm::mv_bfs_core(sm::MixedVerBfsConfig {
            n_replicas: 63, has_version_fence: true, fence_require_all: false, ..
        }, 63);
        assert(!r63_trunc.safe && r63_trunc.violation_code == sm::MV_VIOL_PREMATURE_FENCE &&
               r63_trunc.cex_len == 16 && r63_trunc.cex_truncated);
    }
    print("[53B-VERIF-UNIFY 2/5] gfork_sm flow_harness_bfs (ExactStateSet + enum + CEX) & 128B bitmap mv_bfs_core PASS\n"); flush_stdout();

    // ---- Test 3: `gfork_opt` (0 `gpu_vopr` drag, 2->1 `FalsifyCampaign` + hoisted scratches) & `qd_hunt` ----
    {
        var camp = gfork_opt::FalsifyCampaign {};
        gfork_opt::falsify_campaign_init(camp, 16, 3, 2, 2, 42);
        let bugs = gfork_opt::falsify_campaign_run(camp, 48) { arm, g, _, desc =>
            desc[0] = g[0];
            desc[1] = g[1];
            let target = if arm == 0 { 0.5 } else { 0.8 };
            (g[0] - target) * (g[0] - target) - 0.02
        };
        assert(camp.evals == 48 && bugs >= 1 && camp.bugs_found >= 1);
        assert(camp.occ_scratch.len >= 2 && camp.g_scratch.len == 3 && camp.desc_scratch.len == 2);
        assert(is_finite(camp.arm_log_w[0]) && camp.arm_log_w[0] <= 0.0 && camp.arm_log_w[1] <= 0.0);

        // Mixed `map_elites_init` -> `falsify_campaign_step` + `map_elites_seed_from_policy` (P0 #2 + P1 #5 guard!):
        var me_mix = gfork_opt::MapElites {};
        gfork_opt::map_elites_init(me_mix, 16, 3, 2, 99);
        let pol_m: i32[3] = [0, 1, 2];
        let acc_m = gfork_opt::map_elites_seed_from_policy(me_mix, pol_m[..], 2, 2, 99) { g, s, d =>
            let _ = s; d[0] = g[0]; d[1] = g[1]; 0.1
        };
        assert(acc_m >= 1 && me_mix.seeded >= 1 && me_mix.evals >= 1);
        let _, _, _ = gfork_opt::falsify_campaign_step(me_mix, 1) { a, g, s, d =>
            let _ = a; let _ = s; d[0] = g[0]; d[1] = g[1]; -0.5
        };
        assert(me_mix.bugs_found == 1 && me_mix.arm_pulls.len == 1);

        var exp3 = gfork_opt::Exp3Hedge {};
        gfork_opt::exp3_init(exp3, 3, 0.2, 0.05, 7);
        let a = gfork_opt::exp3_select(exp3);
        assert(a >= 0 && a < 3);
        gfork_opt::exp3_update(exp3, a, 1.0);

        let mv_rep = gfork_opt::multiverse_hunt(0 as i64, 500, 16, 9, mv_test_step, mv_test_margin);
        assert(mv_rep.bug_found && mv_rep.total_steps > 0);

        let qd_rep = gfork_tla::qd_hunt_run(0 as i64, 4, 200, 11, "", "", 0.0, 2.0, true, qd_test_step, qd_test_margin, qd_test_feat);
        assert(qd_rep.bug_found && qd_rep.exit_code == gfork_tla::QD_EXIT_BUG_FOUND);
    }
    print("[53B-VERIF-UNIFY 3/5] gfork_opt 2->1 FalsifyCampaign (occ_scratch), Exp3, Multiverse & qd_hunt PASS\n"); flush_stdout();

    // ---- Test 4: `gfork_prism/imdp` (`k=1,2,5,40` outward rounding) & `gfork_tla/imdp` O(V+E) + `tla_imdp_policy_seed` ----
    {
        // 4a. Test `k = 40 (> 32)` general path AND `k = 2, 5 (<= 32)` stack32 path outward rounding!
        var m40 = gfork_prism::MdpGraph {};
        gfork_prism::mdp_reset(m40, 41, 1);
        gfork_prism::mdp_begin_state(m40);
        var dsts: u32[>..] = [];
        var los: f64[>..] = [];
        var his: f64[>..] = [];
        for i in 0..40 {
            dsts.push((i + 1) as! u32);
            los.push(0.02);
            his.push(0.03);
        }
        gfork_prism::mdp_add_choice_imdp(m40, 0, dsts[..], los[..], his[..]);
        let p1: f64[1] = [1.0];
        for si in 1..41 {
            gfork_prism::mdp_begin_state(m40);
            let d1: u32[1] = [si as! u32];
            gfork_prism::mdp_add_choice_exact(m40, 0, d1[..], p1[..]);
        }
        gfork_prism::mdp_finalize(m40);
        assert(gfork_prism::mdp_validate(m40));
        var vals41: f64[41] = [0.0; 41];
        for i in 1..41 { vals41[i] = i / 40.0; }
        var scr: i64[>..] = [];
        let min_dn = gfork_prism::imdp_choice_eval(m40, 0, vals41[..], false, false, scr);
        let min_up = gfork_prism::imdp_choice_eval(m40, 0, vals41[..], false, true, scr);
        let max_dn = gfork_prism::imdp_choice_eval(m40, 0, vals41[..], true, false, scr);
        let max_up = gfork_prism::imdp_choice_eval(m40, 0, vals41[..], true, true, scr);
        assert(min_dn <= min_up && min_up <= max_dn && max_dn <= max_up && min_dn > 0.3 && max_up < 0.8);
        // Direct `imdp_choice_eval_stack32` MUST fail-closed (`0.0`/`1.0`) if called on `k = 40 > 32` (P0 #3 guard!).
        assert(gfork_prism::imdp_choice_eval_stack32(m40.c_off[..], m40.e_dst[..], m40.e_prob_lo[..], m40.e_prob_hi[..], m40.is_exact, 0, vals41[..], true, true) == 1.0);
        assert(gfork_prism::imdp_choice_eval_stack32(m40.c_off[..], m40.e_dst[..], m40.e_prob_lo[..], m40.e_prob_hi[..], m40.is_exact, 0, vals41[..], true, false) == 0.0);

        // Also exercise `k = 1, 2, 5` stack32 paths + pure-deterministic deadlock DOT graph in `build_imdp_from_dot`!
        var m5 = gfork_prism::MdpGraph {};
        gfork_prism::mdp_reset(m5, 6, 1);
        gfork_prism::mdp_begin_state(m5);
        let d5: u32[5] = [1, 2, 3, 4, 5];
        let l5: f64[5] = [0.15, 0.15, 0.15, 0.15, 0.15];
        let h5: f64[5] = [0.25, 0.25, 0.25, 0.25, 0.25];
        gfork_prism::mdp_add_choice_imdp(m5, 0, d5[..], l5[..], h5[..]);
        let d2: u32[2] = [1, 5];
        let l2: f64[2] = [0.4, 0.4];
        let h2: f64[2] = [0.6, 0.6];
        gfork_prism::mdp_add_choice_imdp(m5, 1, d2[..], l2[..], h2[..]);
        for si in 1..6 {
            gfork_prism::mdp_begin_state(m5);
            let ds: u32[1] = [si as! u32];
            gfork_prism::mdp_add_choice_exact(m5, 0, ds[..], p1[..]);
        }
        gfork_prism::mdp_finalize(m5);
        let v6: f64[6] = [0.0, 0.1, 0.3, 0.5, 0.7, 0.9];
        let s5_dn = gfork_prism::imdp_choice_eval(m5, 0, v6[..], false, false, scr);
        let s5_up = gfork_prism::imdp_choice_eval(m5, 0, v6[..], true, true, scr);
        let s2_dn = gfork_prism::imdp_choice_eval(m5, 1, v6[..], false, false, scr);
        let s2_up = gfork_prism::imdp_choice_eval(m5, 1, v6[..], true, true, scr);
        assert(s5_dn <= s5_up && s2_dn <= s2_up && s2_dn >= 0.41 && s2_up <= 0.59);
        let dot_det = "digraph G {\ns0 [label=\"st=0\"];\ns1 [label=\"st=1\"];\ns2 [label=\"st=2\"];\ns0 -> s1 [label=\"Go\"];\n}\n";
        var m_det = gfork_prism::MdpGraph {};
        var t_det: u8[>..] = [];
        var pool_e = csr::CsrBytes {};
        let no_r: gfork_tla::ProbRangeRule[0] = [];
        assert(gfork_tla::build_imdp_from_dot(dot_det, pool_e, no_r[..], "st=1", m_det, t_det) && m_det.n_states == 3 && t_det[1] == 1);

        // 4b. `tla_imdp_policy_seed` -> `gfork_opt::falsify_campaign_seed_policy` end-to-end bridge!
        let av = args();
        let tlc_ov: const u8[:] = if av.len > 2 { av[2] } else { "" };
        var td: u8[>..] = [];
        assert(temp_dir(td));
        var dir: u8[>..] = [];
        fs::join(dir, td[..], str("gfork_53b_vu_", pid(), "_", clock_ns()));
        assert(make_dir(dir[..]));
        defer { let _ = fs::remove_tree(dir[..]); }
        var sp: u8[>..] = []; var cp: u8[>..] = [];
        fs::join(sp, dir[..], "ImdpSeed.tla");
        fs::join(cp, dir[..], "ImdpSeed.cfg");
        let tla_imdp = str(
            "---- MODULE ImdpSeed ----\n",
            "EXTENDS Naturals\n",
            "VARIABLE st\n",
            "\\* @prob_range Retry [0.3, 0.5]\n",
            "Init == st = 0\n",
            "Retry == st = 0 /\\ st' = 1\n",
            "Done == st = 1 /\\ st' = 2\n",
            "Next == Retry \\/ Done\n",
            "====\n"
        );
        assert(write_file(sp[..], tla_imdp[..]));
        assert(write_file(cp[..], "INIT Init\nNEXT Next\nCHECK_DEADLOCK FALSE\n"));
        var pol: i32[>..] = [];
        let rc_p, max_a, pres = gfork_tla::tla_imdp_policy_seed(sp[..], cp[..], "st=2",
                                                                 gfork_prism::PrismMode.PmaxOpt, pol, tlc_ov, 30000);
        assert(rc_p == 0 && pol.len >= 3 && max_a >= 1 && pres.p_hi >= pres.p_lo && pres.p_lo > 0.0);
        var c_seed = gfork_opt::FalsifyCampaign {};
        gfork_opt::falsify_campaign_init(c_seed, 16, 4, 2, 1, 77);
        let acc_s = gfork_opt::falsify_campaign_seed_policy(c_seed, pol[..], max_a, 0, 2, 77) { a0, g, sd0, d =>
            let _ = a0; let _ = sd0;
            d[0] = g[0]; d[1] = g[1]; 0.25
        };
        assert(acc_s >= 1 && c_seed.seeded >= 1 && c_seed.evals >= 1);
    }
    print("[53B-VERIF-UNIFY 4/5] gfork_prism imdp (k=40) & gfork_tla O(V+E) + tla_imdp_policy_seed PASS\n"); flush_stdout();

    // ---- Test 5: `gfork_ledger` 16-ahead PREFETCHW & `gfork_search` 1-bit `doc_live`/`doc_lex_live` bitmap ----
    {
        var eng = gfork_ledger::LedgerEngine {};
        gfork_ledger::ledger_init(eng, 128, 256);
        var accts: gfork_ledger::Account[>..] = [];
        for i in 1..65 {
            accts.push(gfork_ledger::Account { id: U128 { lo: i as! u64, hi: 0 }, ledger: 1, code: 1, .. });
        }
        var aerrs: gfork_ledger::BatchResult[>..] = [];
        assert(gfork_ledger::create_accounts_batch(eng, accts[..], 1000, aerrs) == 64 && aerrs.len == 0);
        var xfrs: gfork_ledger::Transfer[>..] = [];
        for i in 1..65 {
            let dst = if i == 64 { 1 } else { i + 1 };
            xfrs.push(gfork_ledger::Transfer {
                id: U128 { lo: (1000 + i) as! u64, hi: 0 },
                debit_account_id: U128 { lo: i as! u64, hi: 0 },
                credit_account_id: U128 { lo: dst as! u64, hi: 0 },
                amount: U128 { lo: 50, hi: 0 }, ledger: 1, code: 1, ..
            });
        }
        var xerrs: gfork_ledger::BatchResult[>..] = [];
        assert(gfork_ledger::create_transfers_batch(eng, xfrs[..], 2000, xerrs) == 64 && xerrs.len == 0);
        // Re-submitting duplicate transfer ID MUST be rejected!
        var dup_x: gfork_ledger::Transfer[1] = [xfrs[0]];
        assert(gfork_ledger::create_transfers_batch(eng, dup_x[..], 2001, xerrs) == 0 && xerrs.len == 1);

        // `gfork_search`: 200 docs across 4 `u64` bitmap words (`doc_live.len == 4`, `doc_lex_live.len == 4` -> 8x RAM cut!)
        var idx = gfork_search::SearchIndex {};
        var lex = gfork_search::LexicalIndex {};
        var cents: f32[64] = [0.0; 64];
        assert(gfork_search::search_init(idx, 64, cents[..], 123));
        var v: f32[64] = [0.0; 64];
        let terms: u32[2] = [10, 20];
        let imps: u16[2] = [500, 200];
        for i in 0..200 {
            v[0] = i * 0.01;
            v[1] = 1.0;
            assert(gfork_search::upsert_hybrid(idx, lex, (1000 + i) as! u32, 1, v[..], terms[..], imps[..]));
        }
        assert(idx.live_docs == 200 && idx.doc_live.len == 4 && lex.doc_lex_live.len == 4);
        // Delete 70 docs across word boundaries (0, 63, 64, 127, 128, 199, etc.), then re-insert & query!
        for i in 0..70 {
            assert(gfork_search::delete_hybrid(idx, lex, (1000 + i * 2) as! u32));
        }
        assert(idx.live_docs == 130);
        var hits: gfork_search::SearchHit[>..] = [];
        let qw: u16[2] = [1, 1];
        let empty_m: gfork_search::MorselMask[0] = [];
        v[0] = 1.99; v[1] = 1.0;
        let _ = gfork_search::search_hybrid(idx, lex, 1, v[..], terms[..], qw[..], empty_m[..], false, 5, 1, 16, hits);
        assert(hits.len == 5);
        for h in hits {
            // Deleted even docs `< 1140` MUST NEVER appear in results!
            let off = (h.doc_id as i64) - 1000;
            assert(!(off >= 0 && off < 140 && (off & 1) == 0));
        }
        var snap: u8[>..] = [];
        assert(gfork_search::search_save_snapshot(idx, snap));
        var idx2 = gfork_search::SearchIndex {};
        assert(gfork_search::search_load_snapshot(idx2, snap[..]) && idx2.live_docs == 130 && idx2.doc_live.len == 3);
        // Slot reuse across word boundaries (`63/64`) + `lex_index_text` + `compact_lexical_index` + `lex_save/load_snapshot`!
        for i in 0..70 {
            v[0] = 3.0 + i * 0.01;
            assert(gfork_search::upsert_doc(idx, (2000 + i) as! u32, 1, v[..]));
        }
        assert(idx.live_docs == 200 && idx.doc_live.len == 4);
        var lex2 = gfork_search::LexicalIndex {};
        for i in 0..70 {
            let _ = gfork_search::lex_index_text(lex2, (500 + i) as! u32, 1, "distributed consensus quorum");
        }
        assert(lex2.doc_lex_live.len == 2);
        let _ = gfork_search::compact_lexical_index(lex2);
        var lsnap: u8[>..] = [];
        assert(gfork_search::lex_save_snapshot(lex2, lsnap));
        var lex3 = gfork_search::LexicalIndex {};
        assert(gfork_search::lex_load_snapshot(lex3, lsnap[..]) && lex3.doc_lex_live.len == 2);
    }
    print("[53B-VERIF-UNIFY 5/5] gfork_ledger PREFETCHW (64 xfrs) & gfork_search 1-bit doc_live/doc_lex_live PASS\n"); flush_stdout();
    print("ALL 53B-VERIF-UNIFY VERIFICATIONS PASSED (5/5)\n");
}
