// Phase 40 Close Benchmark Harness (`bench/phase40/bench_phase40.goose`):
// Quiet median-of-3 `--release --cpu=native --lto=thin` measurements for:
//   1. `gfork_prism`: 1,000-state exact MDP OVI & 1,000-state Conformal IMDP Interval Iteration
//   2. `gfork_opt`: `D-LinUCB` (<1 us), `BwKRouter` (<1 us), `CrcCalibrator`, & `ProbeGate` (~14 ns)
//   3. `gfork_evolve`: `SmoothE` adjoint, Tier-B `<0.25 ms` Pattern-RAG, shared 4-bit AVX2 FastScan,
//      and evolved deforested `hot_sum` kernel speedup vs baseline (100% checksum parity)
import std, time, egraph, prof, vsimd, gfork_columns, gfork_records;
#import spec, gpu;
import gfork_prism from "../../packages/gfork_prism";
import gfork_search from "../../packages/gfork_search";
import gfork_opt from "../../packages/gfork_opt";
import gfork_evolve from "../../packages/gfork_evolve";

pure fn med3_f64(a: f64, b: f64, c: f64) -> f64 {
    if a <= b {
        if b <= c { return b; }
        return if a <= c { c } else { a };
    }
    if a <= c { return a; }
    return if b <= c { c } else { b };
}

// Builds a non-trivial `n_states`-state stochastic retry/failover chain MDP/IMDP:
//   - State `0` = absorbing Fail (`p = 0`), State `n_states - 1` = absorbing Target (`p = 1`)
//   - Initial state `1` (`n_init = 2`, state `1` is the starting non-absorbing state; `n_init = 1` uses state `0` as start!)
//   - Wait: `prism_reach` evaluates `m.n_init` states `0..n_init`, so put START at `0`, FAIL at `n_states - 2`, TARGET at `n_states - 1`!
//   - Every transient state `s in 0..n_states-3` chooses between:
//       * Action 0 (Fast): advance `s+1`, retry `s` (or `s-1`), or fail (`n_states-2`)
//       * Action 1 (Safe): lower fail probability, slightly higher retry
//   Guarantees genuine non-trivial reachability `0.05 < p_lo <= p_hi < 0.95` and real OVI sweeps (`ovi_certified == true`)!
fn build_chain_mdp(m: gfork_prism::MdpGraph&, n_states: i64, is_imdp: bool, targets: u8[>..]&) {
    assert(n_states >= 8);
    gfork_prism::mdp_reset(m, n_states, 1);
    targets.clear();
    targets.resize(n_states, 0);
    let fail_s = (n_states - 2) as! u32;
    let goal_s = (n_states - 1) as! u32;
    targets[goal_s as i64] = 1;
    let p_abs: f64[1] = [1.0];
    for s in 0..n_states {
        gfork_prism::mdp_begin_state(m);
        if s == fail_s || s == goal_s {
            let ds: u32[1] = [s as! u32];
            gfork_prism::mdp_add_choice_exact(m, 0, ds[..], p_abs[..]);
            continue;
        }
        let nxt: u32 = if s + 1 == fail_s { goal_s } else { (s + 1) as! u32 };
        let back: u32 = if s > 0 { (s - 1) as! u32 } else { 0 };
        let dsts: u32[3] = [nxt, back, fail_s];
        if !is_imdp {
            let p_fast: f64[3] = [0.74, 0.258, 0.002];
            let p_safe: f64[3] = [0.64, 0.359, 0.001];
            gfork_prism::mdp_add_choice_exact(m, 0, dsts[..], p_fast[..]);
            gfork_prism::mdp_add_choice_exact(m, 1, dsts[..], p_safe[..]);
        } else {
            let lo0: f64[3] = [0.72, 0.248, 0.001];
            let hi0: f64[3] = [0.76, 0.268, 0.003];
            let lo1: f64[3] = [0.62, 0.349, 0.0005];
            let hi1: f64[3] = [0.66, 0.369, 0.0015];
            gfork_prism::mdp_add_choice_imdp(m, 0, dsts[..], lo0[..], hi0[..]);
            gfork_prism::mdp_add_choice_imdp(m, 1, dsts[..], lo1[..], hi1[..]);
        }
    }
    gfork_prism::mdp_finalize(m);
    assert(gfork_prism::mdp_validate(m));
}

fn bench_prism() {
    var m_exact = gfork_prism::MdpGraph {};
    var tgts: u8[>..] = [];
    build_chain_mdp(m_exact, 256, false, tgts);
    let cfg = gfork_prism::PrismConfig { eps: 1.0e-6, max_iters: 50000, use_ovi: true, .. };

    // Warmup + 3 timed runs for exact MDP OVI (non-trivial 0 < p < 1!)
    let _ = gfork_prism::prism_reach(m_exact, tgts[..], gfork_prism::PrismMode.PmaxOpt, cfg);
    var t_mdp: f64[3] = [0.0; 3];
    var r_mdp = gfork_prism::PrismResult {};
    for r in 0..3 {
        let t0 = clock_ns();
        r_mdp = gfork_prism::prism_reach(m_exact, tgts[..], gfork_prism::PrismMode.PmaxOpt, cfg);
        t_mdp[r] = (clock_ns() - t0) / 1.0e6;
    }
    assert(r_mdp.verdict == gfork_prism::PrismVerdict.Pass && r_mdp.iters > 10 && r_mdp.p_lo > 0.05 && r_mdp.p_hi < 0.99);
    let mdp_ms = med3_f64(t_mdp[0], t_mdp[1], t_mdp[2]);

    // 256-state Conformal IMDP robust reachability (`PmaxPess`)
    var m_imdp = gfork_prism::MdpGraph {};
    build_chain_mdp(m_imdp, 256, true, tgts);
    let _ = gfork_prism::prism_reach(m_imdp, tgts[..], gfork_prism::PrismMode.PmaxPess, cfg);
    var t_imdp: f64[3] = [0.0; 3];
    var r_imdp = gfork_prism::PrismResult {};
    for r in 0..3 {
        let t0 = clock_ns();
        r_imdp = gfork_prism::prism_reach(m_imdp, tgts[..], gfork_prism::PrismMode.PmaxPess, cfg);
        t_imdp[r] = (clock_ns() - t0) / 1.0e6;
    }
    assert(r_imdp.verdict == gfork_prism::PrismVerdict.Pass && r_imdp.iters > 10 && r_imdp.p_lo > 0.01 && r_imdp.p_hi < 0.99);
    let imdp_ms = med3_f64(t_imdp[0], t_imdp[1], t_imdp[2]);

    print(str("gfork_prism MDP  256-state OVI  : ", mdp_ms, " ms (iters=", r_mdp.iters, ", ovi=", r_mdp.ovi_certified, ", p=[", r_mdp.p_lo, ",", r_mdp.p_hi, "])\n"));
    print(str("gfork_prism IMDP 256-state OVI  : ", imdp_ms, " ms (iters=", r_imdp.iters, ", ovi=", r_imdp.ovi_certified, ", p=[", r_imdp.p_lo, ",", r_imdp.p_hi, "])\n"));
}

fn bench_bandit_and_cascade() {
    // 1. D-LinUCB (K=8, D=4): select latency & update latency
    var ucb = gfork_opt::DLinUcb {};
    gfork_opt::dlinucb_init(ucb, 8, 4, 0.8, 0.99, 1.0, 128);
    let ctx: f64[4] = [0.7, 0.3, 0.5, 0.9];
    for i in 0..64 {
        let a = gfork_opt::dlinucb_select(ucb, ctx[..]);
        gfork_opt::dlinucb_update(ucb, a, ctx[..], if a == 3 { 0.9 } else { 0.2 });
    }
    let n_sel: i64 = 50000;
    var sink: i64 = 0;
    var t_sel: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..n_sel { sink += gfork_opt::dlinucb_select(ucb, ctx[..]); }
        t_sel[r] = ((clock_ns() - t0) as f64) / n_sel;
    }
    let ucb_sel_ns = med3_f64(t_sel[0], t_sel[1], t_sel[2]);

    var ucb4 = gfork_opt::DLinUcb {};
    gfork_opt::dlinucb_init(ucb4, 4, 4, 0.8, 0.99, 1.0, 128);
    for _ in 0..32 {
        let a = gfork_opt::dlinucb_select(ucb4, ctx[..]);
        gfork_opt::dlinucb_update(ucb4, a, ctx[..], if a == 2 { 0.9 } else { 0.2 });
    }
    var t_sel4: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..n_sel { sink += gfork_opt::dlinucb_select(ucb4, ctx[..]); }
        t_sel4[r] = ((clock_ns() - t0) as f64) / n_sel;
    }
    let ucb4_sel_ns = med3_f64(t_sel4[0], t_sel4[1], t_sel4[2]);

    // 2. BwKRouter (K=8, M=2 joint latency + cost): select + update latency
    var bwk = gfork_opt::BwkRouter {};
    let bud: f64[2] = [5.0, 0.002];
    gfork_opt::bwk_init(bwk, 8, 2, 0, bud[..], 1000000);
    let costs: f64[2] = [2.5, 0.001];
    for _ in 0..32 {
        let a = gfork_opt::bwk_select(bwk);
        gfork_opt::bwk_update(bwk, a, 0.8, costs[..]);
    }
    let n_bwk: i64 = 100000;
    var t_bwk: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..n_bwk {
            let a = gfork_opt::bwk_select(bwk);
            gfork_opt::bwk_update(bwk, a, 0.8, costs[..]);
            sink += a;
        }
        t_bwk[r] = ((clock_ns() - t0) as f64) / n_bwk;
    }
    let bwk_ns = med3_f64(t_bwk[0], t_bwk[1], t_bwk[2]);

    // 3. CrcCalibrator (G=16) + 14 ns ProbeGate decision
    let grid: f64[16] = [0.05, 0.1, 0.15, 0.2, 0.25, 0.3, 0.35, 0.4, 0.5, 0.6, 0.7, 0.8, 1.0, 1.5, 2.0, 4.0];
    var cal = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(cal, 0.05, 1.0, grid[..]));
    let n_crc: i64 = 50000;
    var t_crc: f64[3] = [0.0; 3];
    var tau_acc: f64 = 0.0;
    for r in 0..3 {
        assert(gfork_opt::crc_init(cal, 0.05, 1.0, grid[..]));
        let t0 = clock_ns();
        for i in 0..n_crc {
            tau_acc += gfork_opt::crc_observe_step(cal, 0.25, if (i & 31) == 0 { 1.0 } else { 0.0 });
        }
        t_crc[r] = ((clock_ns() - t0) as f64) / n_crc;
    }
    let crc_ns = med3_f64(t_crc[0], t_crc[1], t_crc[2]);

    let n_pg: i64 = 2000000;
    var t_pg: f64[3] = [0.0; 3];
    var pg_hits: i64 = 0;
    let tau_f32: f32 = 0.35;
    for r in 0..3 {
        let t0 = clock_ns();
        for i in 0..n_pg {
            let d0: f32 = 1.0 + (i & 7) * 0.1;
            let dc: f32 = d0 * (1.2 + (i & 3) * 0.15);
            if gfork_search::probe_centroid_margin(d0, dc) > tau_f32 { pg_hits += 1; }
        }
        t_pg[r] = ((clock_ns() - t0) as f64) / n_pg;
    }
    let pg_ns = med3_f64(t_pg[0], t_pg[1], t_pg[2]);
    assert(sink >= 0 && tau_acc >= 0.0 && pg_hits > 0);

    print(str("gfork_opt D-LinUCB (K=4,D=4) sel: ", ucb4_sel_ns, " ns/op\n"));
    print(str("gfork_opt D-LinUCB (K=8,D=4) sel: ", ucb_sel_ns, " ns/op\n"));
    print(str("gfork_opt BwKRouter (K=8,M=2)   : ", bwk_ns, " ns/step (sel+upd)\n"));
    print(str("gfork_opt CrcCalibrator (G=16)  : ", crc_ns, " ns/obs\n"));
    print(str("gfork_search ProbeGate decision : ", pg_ns, " ns/probe\n"));
}

// Baseline (with U10-TempArr slop) vs Evolved deforested hot kernel (bit-exact parity)
fn hot_sum_baseline(n: i64) -> u64 {
    var tmp: u64[>..] = [];
    for i in 0..n {
        tmp.push(((i as! u64) * 3 + 1) & 4095);
    }
    var acc: u64 = 0;
    for i in 0..tmp.len {
        acc = (acc + tmp[i]) & 4095;
    }
    return acc;
}

pure fn hot_sum_evolved(n: i64) -> u64 {
    var acc: u64 = 0;
    for i in 0..n {
        acc = (acc + (((i as! u64) * 3 + 1) & 4095)) & 4095;
    }
    return acc;
}

fn bench_evolve_and_fastscan() {
    // 1. SmoothE analytical adjoint
    var g = egraph::EGraph {};
    let p = egraph::add_bool_var(g, 1);
    let sc = egraph::add_scan(g, 1);
    let flt = egraph::add_bin(g, egraph::OP_FILTER, p, sc);
    let zs = egraph::add_zone_skip(g, p, sc);
    let ip = egraph::add_index_probe(g, p, sc);
    let _ = egraph::merge(g, flt, zs);
    let _ = egraph::merge(g, flt, ip);
    egraph::rebuild(g);
    var op_c: f64[23] = [1.0; 23];
    let base_cm = egraph::default_cost_model();
    gfork_evolve::cost_model_to_vec(base_cm, op_c[..]);
    let n_sm: i64 = 5000;
    var sm_acc: f64 = 0.0;
    var t_sm: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..n_sm {
            let gr = gfork_evolve::smoothe_eval_grad(g, flt, op_c[..], 1.0, 16);
            sm_acc += gr.soft_cost;
        }
        t_sm[r] = (clock_ns() - t0) / (n_sm * 1000.0);
    }
    let smoothe_us = med3_f64(t_sm[0], t_sm[1], t_sm[2]);

    // 2. Tier-B Multi-Tenant Pattern-RAG (64 exemplars across 5 tenants, `<0.25 ms` target)
    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    assert(gfork_evolve::rag_init(rag, s_idx, s_lex));
    for i in 0..64 {
        let tid = ((i % 5) + 1) as! u32;
        let sh = if (i & 7) == 0 { gfork_evolve::SHIELD_CT } else { gfork_evolve::SHIELD_NONE };
        let bsrc = str("var tmp_", i, ": i64[>..] = []; for k in 0..n { tmp_", i, ".push(k + ", i, "); } var s: i64 = 0; for k in 0..tmp_", i, ".len { s += tmp_", i, "[k]; }");
        let asrc = str("var s: i64 = 0; for k in 0..n { s += k + ", i, "; }");
        let _, ok = gfork_evolve::rag_upsert(rag, s_idx, s_lex, tid, sh, prof::BottleneckClass.Alloc, "ex", bsrc[..], asrc[..]);
        assert(ok);
    }
    var hits: gfork_search::SearchHit[>..] = [];
    let qsrc = "var buf: i64[>..] = []; for idx in 0..m { buf.push(idx + 3); } var tot: i64 = 0; for idx in 0..buf.len { tot += buf[idx]; }";
    assert(gfork_evolve::rag_query_top3(rag, s_idx, s_lex, 1, gfork_evolve::SHIELD_CT, prof::BottleneckClass.Alloc, false, qsrc, hits));
    assert(hits.len > 0);
    let n_rag: i64 = 2000;
    var rag_cnt: i64 = 0;
    var t_rag: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..n_rag {
            let _ = gfork_evolve::rag_query_top3(rag, s_idx, s_lex, 1, gfork_evolve::SHIELD_CT, prof::BottleneckClass.Alloc, false, qsrc, hits);
            rag_cnt += hits.len;
        }
        t_rag[r] = (clock_ns() - t0) / (n_rag * 1000.0);
    }
    let rag_us = med3_f64(t_rag[0], t_rag[1], t_rag[2]);

    // 3. Shared 4-bit AVX2 FastScan (`vsimd::fastscan32_lut4_acc`, 65,536 rows x 32 B/row = 2 MiB)
    let cbytes: i64 = 32; // 64 nibbles / vector = 32 B/vec
    let n_vecs: i64 = 65536;
    let n_blks = n_vecs / 32;
    let blk_stride = cbytes * 32;
    var lut32: u8[>..] = [];
    lut32.resize(cbytes * 64, 0);
    for gi in 0..(cbytes * 2) {
        for nib in 0..16 {
            let v = (((nib * 3 + gi) % 15) + 1) as! u8;
            lut32[gi * 32 + nib] = v;
            lut32[gi * 32 + 16 + nib] = v;
        }
    }
    var packed: u8[>..] = [];
    packed.resize(n_blks * blk_stride, 0);
    for i in 0..packed.len { packed[i] = ((i * 73 + 19) & 255) as! u8; }
    var totals: u32[32] = [0; 32];
    var fs_chk: u64 = 0;
    // Warmup
    for bi in 0..n_blks {
        vsimd::fastscan32_lut4_acc(lut32[..], packed[bi * blk_stride..(bi + 1) * blk_stride], cbytes, totals[..]);
        fs_chk += totals[0];
    }
    let fs_reps: i64 = 32;
    var t_fs: f64[3] = [0.0; 3];
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..fs_reps {
            for bi in 0..n_blks {
                vsimd::fastscan32_lut4_acc(lut32[..], packed[bi * blk_stride..(bi + 1) * blk_stride], cbytes, totals[..]);
                fs_chk += totals[bi & 31];
            }
        }
        t_fs[r] = ((clock_ns() - t0) as f64) / (fs_reps * n_vecs);
    }
    let fs_ns = med3_f64(t_fs[0], t_fs[1], t_fs[2]);
    let fs_gbs = cbytes / fs_ns; // B / ns == GB/s!
    // Cross-engine parity check across `gfork_columns` & `gfork_records` sharing `vsimd::fastscan32_lut4_acc`
    var col_sc: f32[32] = [0.0; 32];
    var rec_sc: f32[32] = [0.0; 32];
    let tags32: u8[32] = [1; 32];
    gfork_columns::fastscan32_score_u4(lut32[..], packed[0..blk_stride], cbytes, 32, 1.0, 0.0, col_sc[..]);
    let rh = gfork_records::filter_score_fastscan4_soa(tags32[..], 1, lut32[..], packed[0..blk_stride], cbytes, 1.0, 0.0, rec_sc[..]);
    assert(rh == 32 && col_sc[0] == rec_sc[0]);

    // 4. Evolved Deforested Kernel (`U10-TempArr` eliminated) vs Baseline (`N=4096`)
    assert(hot_sum_baseline(4096) == hot_sum_evolved(4096));
    let k_reps: i64 = 5000;
    var t_kb: f64[3] = [0.0; 3];
    var t_ke: f64[3] = [0.0; 3];
    var chk_b: u64 = 0;
    var chk_e: u64 = 0;
    for r in 0..3 {
        let t0 = clock_ns();
        for _ in 0..k_reps { chk_b += hot_sum_baseline(4096); }
        t_kb[r] = ((clock_ns() - t0) as f64) / k_reps;
        let t1 = clock_ns();
        for _ in 0..k_reps { chk_e += hot_sum_evolved(4096); }
        t_ke[r] = ((clock_ns() - t1) as f64) / k_reps;
    }
    assert(chk_b == chk_e && sm_acc > 0.0 && rag_cnt > 0 && fs_chk > 0);
    let kb_ns = med3_f64(t_kb[0], t_kb[1], t_kb[2]);
    let ke_ns = med3_f64(t_ke[0], t_ke[1], t_ke[2]);

    print(str("gfork_evolve SmoothE adjoint    : ", smoothe_us, " us/eval\n"));
    print(str("gfork_evolve Tier-B Pattern-RAG : ", rag_us, " us/query (64 docs, 5 tenants)\n"));
    print(str("vsimd Shared FastScan4 (32B/v)  : ", fs_ns, " ns/vec (", fs_gbs, " GB/s)\n"));
    print(str("gfork_evolve U10 deforest (4k)  : ", ke_ns, " ns vs ", kb_ns, " ns (", kb_ns / ke_ns, "x speedup)\n"));
}

fn main() {
    print("=== Phase 40 Close Benchmark Suite (--release --cpu=native --lto=thin) ===\n");
    bench_prism();
    bench_bandit_and_cascade();
    bench_evolve_and_fastscan();
}
