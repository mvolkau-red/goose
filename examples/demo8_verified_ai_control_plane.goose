// Stage 53C (`53C-FUSED-EXAMPLES`): Demo #8 — "Verified AI Control Plane"
// Fuses 6 AI/Verification/Control packages + durable O_DIRECT tenant-isolated vector search:
//   1. `gfork_prism`: 1,000-state empirical IMDP SLA verification (`prism_reach_with_cert` + `prism_verify_ovi_cert`)
//   2. `gfork_decide`: Tier-0 `.rodata` triage + BLAKE3 cache + `banach_certify_weights`/TRM + `ChunkRegistry` grounded `tsearch`
//   3. `gfork_opt`: `BwkRouter` budgeted bandit + `GpModel`/`TurboRegion`/`qLogEI` + `SaviTest`/`SafetyCtrl` + `CrcCalibrator`/`DtAciCalibrator`
//   4. `gfork_ml`: `Q8_0` AVX2 GEMV + `INT4 TL1` `vpshufb` GEMV + CROWN/IBP certification + wait-free `ModelSlotRing` hot-swap
//   5. `gfork_evolve`: `EggMind` schedule prediction + `SmoothE` differentiable e-graph cost gradient
//   6. `gfork_search` + `gfork_pack.pac`: durable `O_DIRECT` `search_wal_put_doc` + `search_dense_pac_filter` tenant isolation
import std, os, fs, sim, spec, app, comptime, storage_sim, gfork_core, gfork_kv, gfork_pack.pac, gfork_search, gfork_prism, gfork_decide, gfork_opt, gfork_ml, gfork_evolve, egraph;

#insert #run app::auto(BUILD_MODE);

fn verify_prism_1k_imdp() -> f64 {
    // 1,000-state empirical IMDP (states 0..998 progress toward absorbing SLA-OK target 999, state 998 -> 999).
    var m = gfork_prism::MdpGraph {};
    let n_states: i64 = 1000;
    gfork_prism::mdp_reset(m, n_states, 1);
    for st in 0..n_states {
        gfork_prism::mdp_begin_state(m);
        if st == n_states - 1 {
            let ds: u32[1] = [(n_states - 1) as! u32];
            let ps: f64[1] = [1.0];
            gfork_prism::mdp_add_choice_exact(m, 0, ds[..], ps[..]);
        } else {
            let nxt = (st + 1) as! u32;
            let ds: u32[2] = [nxt, (n_states - 1) as! u32];
            let cnts: i64[2] = [80, 20];
            assert(gfork_prism::mdp_add_choice_empirical(m, 0, ds[..], cnts[..], 0.05));
        }
    }
    gfork_prism::mdp_finalize(m);
    var targets: u8[>..] = [];
    targets.resize(n_states, 0);
    targets[n_states - 1] = 1;
    var lo: f64[>..] = [];
    var hi: f64[>..] = [];
    let cfg = gfork_prism::PrismConfig { eps: 1.0e-4, max_iters: 4000, use_ovi: true, cmp: gfork_prism::PrismCmp.CmpGe, threshold: 0.90 };
    let res, ok = gfork_prism::prism_reach_with_cert(m, targets[..], gfork_prism::PrismMode.PminPess, cfg, lo, hi);
    assert(ok && res.states == 1000 && res.p_lo >= 0.90 && res.verdict == gfork_prism::PrismVerdict.Pass);
    assert(gfork_prism::prism_verify_ovi_cert(m, targets[..], lo[..], hi[..], gfork_prism::PrismMode.PminPess, 1.0e-3));
    return res.p_lo;
}

fn verify_decide_opt_ml_evolve() {
    // 2. `gfork_decide`: Tier-0 `.rodata` triage + BLAKE3 cache + Banach/TRM + grounded `tsearch`
    let feats: f64[16] = [0.1, 0.2, 0.0, 0.1, 0.0, 0.0, 0.1, 0.2, 0.0, 0.1, 0.0, 0.0, 0.1, 0.0, 0.0, 0.1];
    let t0_dec = gfork_decide::tier0_triage_slop(feats[..]);
    assert(t0_dec.source == gfork_decide::DecisionSource.Tier0Rodata || t0_dec.source == gfork_decide::DecisionSource.Tier0Rule);
    var dec = gfork_decide::DecideHandle {};
    let dcfg = gfork_decide::DecideConfig {};
    gfork_decide::init_from_config(dec, dcfg);
    defer gfork_decide::close(dec);
    assert(gfork_decide::cache_seed(dec, gfork_decide::TAG_NOUL, "allow_deploy?", "{\"answer\":true,\"confidence\":0.96}"));
    // Uncalibrated handle abstains fail-closed; once CRC-calibrated (>=25 obs), returns cached Tier1Cache decision!
    let hit_uncal = gfork_decide::decide_noul(dec, "allow_deploy?", false);
    assert(hit_uncal.cache_hit && hit_uncal.abstained);
    for _ in 0..25 { let _ = gfork_decide::calibrate_observe(dec, 0.50, 0.0); }
    let hit = gfork_decide::decide_noul(dec, "allow_deploy?", false);
    assert(hit.cache_hit && !hit.abstained && hit.value);

    let w_rec: f64[16] = [
        0.15, 0.05, 0.0, 0.0,
        0.05, 0.15, 0.0, 0.0,
        0.0,  0.0,  0.15, 0.05,
        0.0,  0.0,  0.05, 0.15,
    ];
    let w_head: f64[16] = [
        1.0, 0.0, 0.0, 0.0,
        0.0, 1.0, 0.0, 0.0,
        0.0, 0.0, 1.0, 0.0,
        0.0, 0.0, 0.0, 1.0,
    ];
    let bc = gfork_decide::banach_certify_weights(w_rec, 0.5, 1.0);
    assert(bc.certified && bc.gamma_eff_up < 1.0);
    let x4: f64[4] = [0.8, 0.1, 0.0, 0.0];
    let act_i, _, steps = gfork_decide::trm_contractive_decide(x4, w_rec, w_head, 0.5, 16, 1.0e-4);
    assert(act_i == 0 && steps >= 1);

    // 3. `gfork_opt`: `BwkRouter` + `GpModel`/`qLogEI` + `SaviTest`/`SafetyCtrl` + `CrcCalibrator`/`DtAciCalibrator`
    var bwk = gfork_opt::BwkRouter {};
    let bud: f64[1] = [0.5];
    gfork_opt::bwk_init(bwk, 3, 1, 0, bud[..], 32);
    for _ in 0..8 {
        let arm = gfork_opt::bwk_select(bwk);
        let cost: f64[1] = [if arm == 1 { 0.2 } else { 0.4 }];
        gfork_opt::bwk_update(bwk, arm, if arm == 1 { 0.9 } else { 0.3 }, cost[..]);
    }
    var gp = gfork_opt::GpModel {};
    gfork_opt::gp_init(gp, 2, 0, 32);
    let xs_gp: f64[8] = [0.1, 0.2, 0.5, 0.5, 0.8, 0.3, 0.2, 0.9];
    let ys_gp: f64[4] = [0.3, 0.9, 0.6, 0.4];
    assert(gfork_opt::gp_fit(gp, xs_gp[..], ys_gp[..], 4, 10));
    var tr_gp = gfork_opt::TurboRegion {};
    gfork_opt::turbo_init(tr_gp, 2);
    var x_next: f64[2] = [0.0, 0.0];
    let _ = gfork_opt::gp_propose_qlogei(gp, tr_gp, 0.9, 77, 16, x_next[..]);
    let mu_p, var_p = gfork_opt::gp_predict(gp, x_next[..]);
    assert(var_p >= 0.0 && mu_p == mu_p);

    var sctl = gfork_opt::safety_ctrl_init<i64>(10, 50.0, 2, 0.05);
    let atok = gfork_opt::issue_actuation_token(1);
    assert(gfork_opt::safety_ctrl_propose<i64>(sctl, 20, atok));
    var promoted = false;
    for _ in 0..24 {
        let rc_o = gfork_opt::safety_ctrl_observe<i64>(sctl, 10.0, 30.0, 8);
        if rc_o == 1 { promoted = true; break; }
    }
    assert(promoted && gfork_opt::safety_ctrl_read<i64>(sctl) == 20);
    // Dwell 2 ticks, propose candidate 30, then inject SLA breach (99.0 > 50.0) -> MUST rollback (-1) to 20!
    let _ = gfork_opt::safety_ctrl_observe<i64>(sctl, 10.0, 10.0, 8);
    let _ = gfork_opt::safety_ctrl_observe<i64>(sctl, 10.0, 10.0, 8);
    let atok2 = gfork_opt::issue_actuation_token(2);
    assert(gfork_opt::safety_ctrl_propose<i64>(sctl, 30, atok2));
    assert(gfork_opt::safety_ctrl_observe<i64>(sctl, 99.0, 10.0, 8) == -1 && gfork_opt::safety_ctrl_read<i64>(sctl) == 20);

    var dtaci = gfork_opt::dtaci_cal_init(0.05, 0.5);
    let _, q_out = gfork_opt::dtaci_cal_observe(dtaci, 0.2);
    assert(q_out > 0.0);

    // 4. `gfork_ml`: Q8_0 AVX2 GEMV + INT4 TL1 vpshufb GEMV + CROWN/IBP + wait-free `ModelSlotRing` hot-swap
    var w32: f32[32] = [0.25; 32];
    var x32: f32[32] = [0.5; 32];
    var wq8: u8[32] = [0; 32]; var xq8: u8[32] = [0; 32];
    let ws0 = gfork_ml::q8_0_quantize_block32(w32[..], wq8[..]);
    let xs0 = gfork_ml::q8_0_quantize_block32(x32[..], xq8[..]);
    let ws_a: f32[1] = [ws0]; let xs_a: f32[1] = [xs0];
    var y_q8: f32[1] = [0.0];
    assert(gfork_ml::q8_0_gemv_avx2(wq8[..], ws_a[..], xq8[..], xs_a[..], 1, 1, y_q8[..]) && y_q8[0] > 3.5);

    var wq4: u8[16] = [0; 16];
    let w4s = gfork_ml::int4_tmac_quantize_row(w32[..], wq4[..], 32);
    let w4s_a: f32[1] = [w4s];
    var packed_tl1: u8[>..] = [];
    assert(gfork_ml::int4_tl1_pack_weights32(wq4[..], 1, 32, packed_tl1));
    var lut32: u8[>..] = [];
    let tl_xs, tl_bias, ok_lut = gfork_ml::int4_tl1_build_lut32(x32[..], 32, lut32);
    var y_tl1: f32[1] = [0.0];
    assert(ok_lut && gfork_ml::int4_tl1_gemv_vpshufb(packed_tl1[..], w4s_a[..], lut32[..], tl_xs, tl_bias, 1, 32, y_tl1[..]) && y_tl1[0] > 3.0);

    var mlp = gfork_ml::GfmMlp {
        in_d: 2, hid_d: 2, out_d: 2, act: gfork_ml::ACT_RELU,
        w1: [1.0, 0.0, 0.0, 1.0], b1: [0.5, 0.0],
        w2: [2.0, -0.5, -0.5, 1.0], b2: [1.0, 0.0],
        ..
    };
    let in_lo: f64[2] = [0.5, 0.0]; let in_hi: f64[2] = [1.0, 0.2];
    let margin_lo, ok_cr = gfork_ml::certify_margin_crown(mlp, 0, 1, in_lo[..], in_hi[..]);
    assert(ok_cr && margin_lo > 0.0);
    var ibp_y: gfork_prism::Iv[2] = [gfork_prism::Iv {}, gfork_prism::Iv {}];
    assert(gfork_ml::certify_gfm_ibp(mlp, in_lo[..], in_hi[..], ibp_y[..]) && ibp_y[0].lo > ibp_y[1].hi);

    var ring = gfork_ml::ModelSlotRing {};
    gfork_ml::ring_init(ring);
    defer gfork_ml::ring_close(ring);
    let pg_bad, ok_pb = build_shared<u8>(64) { pb =>
        let d = page_slice_mut<u8>(pb);
        for i in 0..64 { d[i] = 0x10; }
        true
    };
    let pg_good, ok_pg = build_shared<u8>(64) { pb =>
        let d = page_slice_mut<u8>(pb);
        for i in 0..64 { d[i] = 0x20; }
        true
    };
    assert(ok_pb && ok_pg);
    let dig: u8[32] = [0xAB; 32];
    let _, ok_rej = gfork_ml::ring_publish_certified(ring, pg_bad, dig, false);
    let mh, ok_pub = gfork_ml::ring_publish_certified(ring, pg_good, dig, ok_cr && margin_lo > 0.0);
    assert(!ok_rej && ok_pub && mh.valid && gfork_ml::ring_epoch(ring) >= 1);
    let sp_acq, acq_h, ok_acq = gfork_ml::ring_acquire(ring);
    assert(ok_acq && acq_h.valid);
    shared_release(sp_acq);

    // 5. `gfork_evolve`: `EggMind` schedule prediction + `SmoothE` differentiable e-graph cost gradient
    var eg = egraph::EGraph {};
    let c_x = egraph::add_var(eg, 0);
    let c_1 = egraph::add_const(eg, 1);
    let c_m = egraph::add_bin(eg, egraph::OP_MUL, c_x, c_1);
    let _ = egraph::merge(eg, c_m, c_x);
    egraph::rebuild(eg);
    let sched = gfork_evolve::eggmind_predict_schedule(eg);
    assert(gfork_evolve::eggmind_schedule_rules(sched).len > 0);
    var op_c: f64[23] = [1.0; 23];
    let sg = gfork_evolve::smoothe_eval_grad(eg, egraph::find(eg, c_m), op_c[..], 1.0, 16);
    assert(sg.soft_cost >= 0.0);
}

// Durable `O_DIRECT` `GforkSearch` + `PAC` tenant isolation + grounded `tsearch`!
fn verify_durable_search_pac() -> i64 {
    var td: u8[>..] = []; assert(temp_dir(td));
    let dir = fs::join(td[..], str("gfork_demo8_", pid(), "_", time_ns())[..]);
    let img = fs::join(dir[..], "search.gfc");
    assert(fs::make_dirs(dir[..]));
    defer { let _ = fs::remove_tree(dir[..]); }

    var s = sim::Sim {}; sim::init_seed(s, 53801, 10000);
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { n_shards: 1, durability: gfork_kv::Durability.QuorumSync, ordered: true, wal_zone_bytes: 262144, disk_cap_bytes: 2097152, .. };
    assert(gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, dir[..], img[..], true));
    defer storage_sim::direct_close(dev);

    var sidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(sidx, 16));
    var lex = gfork_search::LexicalIndex {};
    var reg = gfork_decide::ChunkRegistry {};

    for i in 0..8 {
        var v: f32[16] = [0.0; 16];
        v[i % 16] = 1.0;
        let tid: u32 = if i < 4 { 1 } else { 2 };
        let did = (100 + i) as! u32;
        let _, ok_w = gfork_search::search_wal_put_doc(sidx, lex, core, dev, s, did, tid, v[..], "ai control plane doc");
        assert(ok_w);
        assert(gfork_decide::registry_upsert(reg, did, tid, 256));
    }
    var allow_pac = pac::Pac {};
    let allow_ids: u32[2] = [100, 101];
    pac::pac_from_u32s(allow_ids[..], allow_pac);
    var qv: f32[16] = [0.0; 16]; qv[0] = 1.0;
    var hits: gfork_search::SearchHit[>..] = [];
    var skipped: i64 = 0;
    assert(gfork_search::search_dense_pac_filter(sidx, 1, qv[..], allow_pac, 4, hits, skipped));
    assert(hits.len == 2 && hits[0].doc_id == 100);
    // Grounded pointer check: tenant 1 allowed on doc 100, DENIED on tenant 2's doc 104!
    assert(gfork_decide::verify_pointer_grounded(reg, 1, 100, 0, 128));
    assert(!gfork_decide::verify_pointer_grounded(reg, 1, 104, 0, 128));

    var crc = gfork_opt::CrcCalibrator {};
    let grid: f64[3] = [0.1, 0.5, 0.9];
    assert(gfork_opt::crc_init(crc, 0.05, 1.0, grid[..]));
    var ptrs: gfork_decide::GroundedPointer[>..] = [];
    let n_ptrs, _ = gfork_decide::tsearch_retrieve_grounded(sidx, reg, 1, qv[..], qv[..], qv[..], 2, crc, ptrs);
    assert(n_ptrs >= 1 && ptrs[0].tenant_id == 1);
    return hits.len;
}

@spec::scenario("ai_control_plane_safety", "sim", 4)
fn scen_ai_control_plane_safety(ctx: spec::ScenarioCtx&) {
    spec::scenario_given(ctx, "ctrl", "crown_banach_and_pac_tenant_boundary");
    let w_rec: f64[16] = [
        0.15, 0.05, 0.0, 0.0,
        0.05, 0.15, 0.0, 0.0,
        0.0,  0.0,  0.15, 0.05,
        0.0,  0.0,  0.05, 0.15,
    ];
    let alpha = 0.4 + ((ctx.seed % 3) as! f64) * 0.1;
    let bc = gfork_decide::banach_certify_weights(w_rec, alpha, 1.0);
    spec::scenario_when(ctx, "router", "ctrl", "certify_and_isolate_tenant");
    var reg = gfork_decide::ChunkRegistry {};
    assert(gfork_decide::registry_upsert(reg, 10, 1, 128) && gfork_decide::registry_upsert(reg, 20, 2, 128));
    let iso_ok = gfork_decide::verify_pointer_grounded(reg, 1, 10, 0, 64) &&
                 !gfork_decide::verify_pointer_grounded(reg, 1, 20, 0, 64);
    let _ = spec::scenario_always(ctx, "banach_contractive_and_tenant_isolated", bc.certified && bc.gamma_eff_up < 1.0 && iso_ok);
    spec::scenario_sometimes(ctx, "higher_km_alpha", alpha >= 0.59);
}

fn main() {
    let p_lo = verify_prism_1k_imdp();
    verify_decide_opt_ml_evolve();
    let n_hits = verify_durable_search_pac();
    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    print("PASS: demo8_verified_ai_control_plane (PRISM 1k-IMDP p_lo=", p_lo, " + Decide/Banach/TRM + BwK/GP/SAVI + Q8/TL1/CROWN/SlotRing + EggMind/SmoothE + O_DIRECT PAC hits=", n_hits, ")");
}
