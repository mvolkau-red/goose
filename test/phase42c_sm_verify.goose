// Phase 42 Stage 42C Verification Suite:
//   Cone 1: `#sm::machine` pure decider, `.rodata` `PtrHash` verb dispatch & `TRANS[S * E]`, Stage-2 Axiom A3
//           purity/no-abort/secret/PII/no-callback gates, neuro-symbolic `Decision<T>` `{accepted, abstained}`
//           `FlowHarness` BFS, TLA+ export, `--release` `0 B` strip, & 5-executable proof.
//   Cone 2: `flow::p()`, `flow::commit_step_typed<S, Ev, Fx>`, 7-Concern Proof-to-Pruning Engine (Traps 1..7),
//           `--topology=fused` vs cluster parity, >60-step chained Saga compensation, & step-gen timer fence.
//   Cone 3: Optional `sm_web::p()` `<M>_exec_<cmd>`, user-route override, `stateDiagram-v2`, `Last-Event-ID` SSE,
//           `/_ops/<m>` `#secret`/`#pii` auto-redaction, & `ops = false` `0 B` strip.
//   Pre-43: `gfork_prism::iv_{sub,mul,relu,dot,mlp_bounds}` (runtime + `#check #run` TinyCC!),
//           `gfork_decide::{sim_step_choice, sim_step_noul, decide_export_sim_imdp_choice}`,
//           & `pattern_rag` LEB128 LGG framing.

#import gfork_prism;
import std, os, fs, proc, sim, storage_sim, time, http_client, prof, gfork_core, gfork_kv, gfork_stream, gfork_search, sse, gfork_prism, flow;
import gfork_opt from "../packages/gfork_opt";
import gfork_ml from "../packages/gfork_ml";
import gfork_decide from "../packages/gfork_decide";
import gfork_evolve from "../packages/gfork_evolve";

var g_pass: i64 = 0;
var g_fail: i64 = 0;

fn check(cond: bool, label: const u8[:], detail: const u8[:] = "") {
    if cond {
        print("PASS: ", label);
        g_pass += 1;
    } else {
        print("FAIL: ", label);
        if detail.len > 0 { print("  ", detail); }
        g_fail += 1;
    }
}

fn find_goose_bin() -> u8[>..] {
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { return str("build_win/goose.exe"); }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { return str("/home/dadhi/goose_wsl_mod/goose"); }
        if file_exists("build/goose") { return str("build/goose"); }
    }
    return str("goose");
}

fn run_cmd(argv: (const u8[:])[:]) -> i64, u8[>..] {
    let res = proc::run(argv);
    var combined: u8[>..] = [];
    combined.append(res.out[..]);
    if res.err.len > 0 {
        if combined.len > 0 { combined.push('\n'); }
        combined.append(res.err[..]);
    }
    return res.code, combined;
}

// ---- Stage 2 `#check #run` TinyCC safety proof of `gfork_prism::iv_mlp_bounds`! ----
#check #run {
    let xs: gfork_prism::Iv[2] = [
        gfork_prism::Iv { lo: -1.0, hi: 1.0 },
        gfork_prism::Iv { lo: 0.0, hi: 2.0 },
    ];
    let w1: f64[4] = [1.0, -0.5, -1.0, 0.5];
    let b1: f64[2] = [0.25, 0.0];
    let w2: f64[2] = [0.5, -0.25];
    let b2: f64[1] = [0.1];
    var out_y: gfork_prism::Iv[1] = [gfork_prism::Iv {}];
    assert(gfork_prism::iv_mlp_bounds(xs[..], w1[..], b1[..], w2[..], b2[..], out_y[..]));
    assert(gfork_prism::iv_valid(out_y[0]) && out_y[0].lo <= 0.1 && out_y[0].hi >= 0.72);
};

// ---- Cone 2 test POD structs (including unit enum, tagged payload enum with required fields, f64, & fixed array!) ----
enum SmPhase { Idle, Active, Done }
enum SmPay { Empty, Bid { amt: i64, uid: u32 } }

struct SmState {
    phase: SmPhase = SmPhase.Idle,
    last:  SmPay   = SmPay.Empty,
    bal:   i64     = 0,
    rate:  f64     = 0.0,
    tags:  u16[2]  = [0, 0],
    flag:  bool    = false,
}

struct SmFx {
    code: i32 = 0,
}

fn test_cone2_traps_and_flow() {
    // 2a. ALL 7 Fail-Closed Soundness Traps!
    let def_p = flow::compute_prune_plan(flow::StepMeta {});
    check(!def_p.prune_idem && !def_p.prune_stream_retry_ack && !def_p.prune_dag_cycle_check &&
          !def_p.prune_credit_window && !def_p.prune_single_flight && def_p.sf_requires_tenant_key &&
          !def_p.prune_mailbox_lock && !def_p.prune_read_acl && def_p.keep_secret_pii_redact &&
          def_p.keep_audit_coverage,
          "2a-def: default StepPrunePlan keeps all 7 safety nets ON fail-closed");

    // Trap 1: `n_fx > 0` NEVER prunes `_idem` AND NEVER prunes stream outbox delivery (even fused + pure_projection!).
    let t1 = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 1, has_idem_law: true, has_comm_law: true, has_assoc_law: true,
        fifo_producer_seq: true, external_http: false, topology: "fused", pure_projection: true,
        dag_acyclic: true, sync_zero_queue: true, ..
    });
    check(!t1.prune_idem && !t1.prune_stream_retry_ack && !t1.prune_credit_window,
          "2a-trap1: n_fx > 0 NEVER prunes _idem, stream delivery, or CreditWindow");

    // Trap 2: `@law::idempotent` + comm WITHOUT associativity NEVER prunes `_idem`;
    // full join-semilattice (`idem && comm && assoc`) DOES prune `_idem`!
    let t2_no_assoc = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_idem_law: true, has_comm_law: true, has_assoc_law: false,
        fifo_producer_seq: false, external_http: false, ..
    });
    let t2_semi = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_idem_law: true, has_comm_law: true, has_assoc_law: true,
        fifo_producer_seq: false, external_http: true, ..
    });
    let t2_fifo = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_idem_law: true, fifo_producer_seq: true, external_http: false, ..
    });
    check(!t2_no_assoc.prune_idem && t2_semi.prune_idem && t2_fifo.prune_idem,
          "2a-trap2: arbitrary retry requires full assoc semilattice; internal FIFO allows @law::idempotent");

    // Trap 3: `--topology=fused` NEVER prunes external HTTP `_idem`!
    let t3 = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, has_idem_law: true, fifo_producer_seq: true,
        external_http: true, topology: "fused", pure_projection: true, ..
    });
    check(!t3.prune_idem, "2a-trap3: --topology=fused NEVER prunes external HTTP _idem");

    // Trap 4: Pure `decide` with `n_ev > 0` NEVER prunes single-writer mailbox; read-only DOES!
    let t4_wr = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 1, n_fx: 0, pure_projection: true, fast_ram_read: true, ..
    });
    let t4_ro = flow::compute_prune_plan(flow::StepMeta {
        n_ev: 0, n_fx: 0, pure_projection: true, fast_ram_read: true, is_mutator: false, ..
    });
    check(!t4_wr.prune_mailbox_lock && t4_ro.prune_mailbox_lock && t4_ro.prune_idem && t4_ro.prune_single_flight,
          "2a-trap4: mailbox lock pruned ONLY on read-only (n_ev==0 && n_fx==0)");

    // Trap 5: `dag_acyclic` alone NEVER prunes `CreditWindow` on async/queued stages!
    let eu: i64[2] = [0, 1];
    let ev: i64[2] = [1, 2];
    let cyc_u: i64[2] = [0, 1];
    let cyc_v: i64[2] = [1, 0];
    let dag_ok = flow::verify_flow_dag_acyclic(3, eu[..], ev[..]);
    let dag_cyc = flow::verify_flow_dag_acyclic(2, cyc_u[..], cyc_v[..]);
    let t5_async = flow::compute_prune_plan(flow::StepMeta {
        n_fx: 0, dag_acyclic: dag_ok, sync_zero_queue: false, pure_projection: true, ..
    });
    let t5_sync = flow::compute_prune_plan(flow::StepMeta {
        n_fx: 0, dag_acyclic: dag_ok, sync_zero_queue: true, pure_projection: true, ..
    });
    check(dag_ok && !dag_cyc && t5_async.prune_dag_cycle_check && !t5_async.prune_credit_window && t5_sync.prune_credit_window,
          "2a-trap5: dag_acyclic prunes cycle check, NOT CreditWindow on async stages");

    // Trap 6: `SingleFlight` under `POLICY_ROW_PRED` enforces tenant+roles key isolation!
    let h_t1 = flow::sf_tenant_key_hash("order/42", 1, 4);
    let h_t2 = flow::sf_tenant_key_hash("order/42", 2, 4);
    let h_r2 = flow::sf_tenant_key_hash("order/42", 1, 1);
    check(def_p.sf_requires_tenant_key && h_t1 != h_t2 && h_t1 != h_r2 && h_t2 != h_r2,
          "2a-trap6: SingleFlight tenant+roles key isolation under POLICY_ROW_PRED");

    // Trap 7: `POLICY_ALWAYS_ALLOW && !secret/pii` folds read ACL while keeping secret/PII redaction & mutator audit!
    let t7_sec = flow::compute_prune_plan(flow::StepMeta {
        policy_class: flow::PRUNE_POLICY_ALLOW, has_secret_or_pii: true, is_mutator: true, ..
    });
    let t7_pub = flow::compute_prune_plan(flow::StepMeta {
        policy_class: flow::PRUNE_POLICY_ALLOW, has_secret_or_pii: false, is_mutator: true, ..
    });
    check(!t7_sec.prune_read_acl && t7_pub.prune_read_acl && t7_pub.keep_secret_pii_redact && t7_pub.keep_audit_coverage,
          "2a-trap7: ACL constant-fold keeps secret/PII redaction & mutator audit independent");

    // 2b. `flow::commit_step_typed` enum+f64+array POD round-trip + bad-bool/bad-topo/empty-id fail-closed + `_idem` pruning!
    var s = sim::Sim { .. }; sim::init_seed(s, 4201, 20000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 131072, disk_cap_bytes: 524288 }));
    var part = gfork_stream::StreamPartition {};
    part.name.append("fx_out");

    // Bad inputs must fail closed (empty obj_id even on read-only, invalid topology, invalid bool byte == 2)!
    let _, _, _, bad_empty_id = flow::commit_step_typed(kv, core, dev, s, part, "", "", SmState {}, false, false, SmFx {}, t4_ro, "fused");
    let _, _, _, bad_topo = flow::commit_step_typed(kv, core, dev, s, part, "acct/bad", "idb", SmState {}, true, false, SmFx {}, def_p, "bogus");
    let bad_bool_raw: u8[1] = [2];
    var bpos: i64 = 0;
    var bv = false;
    let bad_bool_dec = flow::decode_pod(bad_bool_raw[..], bpos, bv);

    // Fused with `n_fx = 1` -> Trap 1 keeps `_idem` ON & enqueues `fx` into `part`!
    let off_before = part.next_offset;
    let st1 = SmState { phase: SmPhase.Active, last: SmPay.Bid { amt: 500, uid: 99 }, bal: 500, rate: 1.25, tags: [11, 22], flag: true };
    let l1, _, app1, ok1 = flow::commit_step_typed(
        kv, core, dev, s, part, "acct/1", "idem-1",
        st1, true, true, SmFx { code: 7 }, def_p, "fused"
    );
    let _, _, app1_dup, ok1_dup = flow::commit_step_typed(
        kv, core, dev, s, part, "acct/1", "idem-1",
        SmState { phase: SmPhase.Done, bal: 999, .. }, true, true, SmFx { code: 8 }, def_p, "fused"
    );
    var loaded = SmState {};
    let lfound, lok = flow::load_state_typed(kv, core, dev, s, "acct/1", loaded);
    let pay_ok = match loaded.last {
        .Bid b => b.amt == 500 && b.uid == 99,
        _ => false,
    };

    // Cluster `"service"` with semilattice pruned `_idem` (`n_fx = 0`) -> skips `_idem` frame!
    let puts_before = kv.hdrs[0].puts + kv.hdrs[1].puts;
    let l2, _, app2, ok2 = flow::commit_step_typed(
        kv, core, dev, s, part, "acct/2", "",
        SmState { phase: SmPhase.Done, bal: 750, rate: -0.5, tags: [33, 44], flag: false }, true, false, SmFx {}, t2_semi, "service"
    );
    let puts_delta = (kv.hdrs[0].puts + kv.hdrs[1].puts) - puts_before;
    var loaded2 = SmState {};
    let lfound2, lok2 = flow::load_state_typed(kv, core, dev, s, "acct/2", loaded2);
    check(!bad_empty_id && !bad_topo && !bad_bool_dec &&
          ok1 && app1 && l1 > 0 && part.next_offset == off_before + 1 && ok1_dup && !app1_dup &&
          lfound && lok && pay_ok && loaded.phase == SmPhase.Active && loaded.bal == 500 && loaded.rate == 1.25 &&
          loaded.tags[0] == 11 && loaded.tags[1] == 22 && loaded.flag &&
          ok2 && app2 && l2 > l1 && puts_delta == 1 &&
          lfound2 && lok2 && loaded2.phase == SmPhase.Done && loaded2.bal == 750 && loaded2.rate == -0.5,
          "2b: commit_step_typed reversible POD (unit+payload enum/f64/array) + fail-closed + _idem pruning (-50% KV puts)");

    // 2c. Fixed Saga > 60 steps (65 steps) chained reverse compensation + separate overall/step deadlines + duplicate/OOO guards!
    let _, s_app, s_ok = flow::saga_start(kv, core, dev, s, part, "saga-big", "st0", 10000);
    var adv_ok = s_ok && s_app;
    for si in 0..65 {
        let ik = str("adv-", si);
        let fp = str("fwd-", si);
        let cp = str("comp-", si);
        let st_to: i64 = if si == 0 { 1000 } else if si == 64 { 5000 } else { 0 };
        let _, _, aok = flow::saga_advance_step(kv, core, dev, s, part, "saga-big", ik[..], fp[..], cp[..], st_to);
        if !aok { adv_ok = false; break; }
    }
    // Stale step-1 timer (`gen=1, now=6000 >= step_deadline 5000`) MUST be fenced strictly by step_gen!
    // Global timer (`gen=0, now=2000`) MUST NOT abort (overall deadline is 10000!);
    // negative gen (`gen=-1`) MUST fail closed!
    let _, stale_app, stale_ok = flow::saga_on_timer_wakeup(kv, core, dev, s, part, "saga-big", "tm-stale", 6000, 1);
    let _, glob_early_app, glob_early_ok = flow::saga_on_timer_wakeup(kv, core, dev, s, part, "saga-big", "tm-glob-early", 2000, 0);
    let _, _, neg_gen_ok = flow::saga_on_timer_wakeup(kv, core, dev, s, part, "saga-big", "tm-neg", 99999, -1);
    var sst_mid = flow::SagaState {};
    let _, _ = flow::saga_load(kv, core, dev, s, "saga-big", sst_mid);
    // Real step-65 timeout (`gen=65, now=6000 > step_deadline 5000`) triggers chained reverse compensation!
    let _, fail_app, fail_ok = flow::saga_on_timer_wakeup(kv, core, dev, s, part, "saga-big", "tm-real", 6000, 65);
    // Out-of-order ack (step 0 while step 64 is pending) MUST fail closed!
    let _, _, ooo_ok = flow::saga_step_compensated(kv, core, dev, s, part, "saga-big", "cack-ooo", 0);
    var unwind_ok = fail_ok && fail_app && !ooo_ok;
    var dup_no_double_enq = true;
    var rev = 64;
    while rev >= 0 {
        let ck = str("cack-", rev);
        let _, _, cok = flow::saga_step_compensated(kv, core, dev, s, part, "saga-big", ck[..], rev);
        if !cok { unwind_ok = false; break; }
        // Redelivered duplicate ack with NEW idem_id on step 64 must NOT enqueue a duplicate compensation!
        if rev == 64 {
            let off_pre = part.next_offset;
            let _, dup_app, dup_ok = flow::saga_step_compensated(kv, core, dev, s, part, "saga-big", "cack-64-redeliv", 64);
            if !dup_ok || dup_app || part.next_offset != off_pre { dup_no_double_enq = false; }
        }
        rev -= 1;
    }
    var sst_end = flow::SagaState {};
    let _, _ = flow::saga_load(kv, core, dev, s, "saga-big", sst_end);
    check(adv_ok && stale_ok && !stale_app && glob_early_ok && !glob_early_app && !neg_gen_ok &&
          sst_mid.status == flow::SagaStatus.Running && sst_mid.deadline_ns == 10000 && sst_mid.step_deadline_ns == 5000 &&
          unwind_ok && dup_no_double_enq && sst_end.status == flow::SagaStatus.Aborted && sst_end.comp_done == 65,
          "2c: 65-step chained Saga separate deadlines + stale/OOO/dup-ack guards PASS");
}

// ---- Pre-Phase-43 hooks verification (IBP, sim_step_choice/noul, IMDP export, pattern_rag LEB128, MAP-Elites) ----
fn test_pre43_hooks() {
    // 4a. `gfork_prism::iv_{sub,mul,relu,dot,mlp_bounds}` + NaN fail-closed + atomic out_y on late NaN!
    let a = gfork_prism::Iv { lo: -2.0, hi: 3.0 };
    let b = gfork_prism::Iv { lo: -1.0, hi: 4.0 };
    let d = gfork_prism::iv_sub(a, b);
    let m = gfork_prism::iv_mul(a, b);
    let r = gfork_prism::iv_relu(a);
    let nan_r = gfork_prism::iv_relu(gfork_prism::iv_nan());
    let nan_m = gfork_prism::iv_mul(a, gfork_prism::iv_nan());
    let xs: gfork_prism::Iv[2] = [gfork_prism::Iv { lo: -1.0, hi: 1.0 }, gfork_prism::Iv { lo: 0.0, hi: 2.0 }];
    let w1: f64[4] = [1.0, -0.5, -1.0, 0.5];
    let b1: f64[2] = [0.25, 0.0];
    let w2: f64[2] = [0.5, -0.25];
    let b2: f64[1] = [0.1];
    var out_y: gfork_prism::Iv[1] = [gfork_prism::Iv {}];
    let mlp_ok = gfork_prism::iv_mlp_bounds(xs[..], w1[..], b1[..], w2[..], b2[..], out_y[..]);
    let pt_in = out_y[0].lo <= 0.725 && 0.725 <= out_y[0].hi;
    // Atomic `out_y` on late-neuron NaN: neuron 1 has NaN bias -> out_y[0] must remain untouched (sentinel 77.0)!
    let w2_2: f64[4] = [0.5, -0.25, 0.5, 0.5];
    let b2_nan: f64[2] = [0.1, 0.0 / 0.0];
    var out_y2: gfork_prism::Iv[2] = [gfork_prism::Iv { lo: 77.0, hi: 77.0 }, gfork_prism::Iv { lo: 88.0, hi: 88.0 }];
    let mlp_nan_ok = gfork_prism::iv_mlp_bounds(xs[..], w1[..], b1[..], w2_2[..], b2_nan[..], out_y2[..]);
    check(d.lo <= -6.0 && d.hi >= 4.0 && m.lo <= -8.0 && m.hi >= 12.0 &&
          r.lo == 0.0 && r.hi == 3.0 && !gfork_prism::iv_valid(nan_r) && !gfork_prism::iv_valid(nan_m) &&
          mlp_ok && pt_in && !mlp_nan_ok && out_y2[0].lo == 77.0,
          "4a: gfork_prism IBP iv_{sub,mul,relu,dot,mlp_bounds} sound + atomic NaN fail-closed + #check #run PASS");

    // 4b. `sim_step_choice` & `sim_step_noul` with initialized CRC+CB exercising accepted + error + fallback + injection!
    var sm_c = gfork_decide::SimDecisionModel { seed: 9001, fault_rate_pct: 5, inject_rate_pct: 10, base_acc_pct: 92, drift_after_step: 40, drift_acc_pct: 60, .. };
    var cb_c = http_client::cb_init(5, 100);
    var crc_c = gfork_opt::CrcCalibrator {};
    let cgrid: f64[5] = [0.2, 0.4, 0.6, 0.8, 1.0];
    assert(gfork_opt::crc_init(crc_c, 0.10, 1.0, cgrid[..]));
    var choice_ok = true;
    for _ in 0..80 {
        let v, ok = gfork_decide::sim_step_choice(sm_c, cb_c, crc_c, 3, 0);
        if !ok || v < 0 || v >= 3 { choice_ok = false; break; }
    }
    // Bad fallback must fail closed WITHOUT mutating `total_calls`!
    let calls_pre = sm_c.total_calls;
    let _, bad_fb = gfork_decide::sim_step_choice(sm_c, cb_c, crc_c, 3, 5);
    let calls_unchanged = sm_c.total_calls == calls_pre && sm_c.total_calls == sm_c.accepted_total + sm_c.fallbacks;

    var sm_n = gfork_decide::SimDecisionModel { seed: 9002, fault_rate_pct: 5, inject_rate_pct: 10, base_acc_pct: 90, drift_after_step: 40, drift_acc_pct: 55, .. };
    var cb_n = http_client::cb_init(5, 100);
    var crc_n = gfork_opt::CrcCalibrator {};
    assert(gfork_opt::crc_init(crc_n, 0.10, 1.0, cgrid[..]));
    var noul_ok = true;
    for _ in 0..80 {
        let _, ok = gfork_decide::sim_step_noul(sm_n, cb_n, crc_n, false);
        if !ok { noul_ok = false; break; }
    }

    // Export empirical confusion counts into a 4-state IMDP (0=start, 1=ok, 2=err, 3=fallback) & check Pmax(err)!
    var mdp = gfork_prism::MdpGraph {};
    gfork_prism::mdp_reset(mdp, 4);
    gfork_prism::mdp_begin_state(mdp);
    let exp_ok = gfork_decide::decide_export_sim_imdp_choice(mdp, 0, 1, 2, 3, sm_c, 0.05);
    // Overflow & zero-count guards in `decide_export_imdp_choice` must fail closed without trapping!
    let exp_zero = gfork_decide::decide_export_imdp_choice(mdp, 1, 1, 2, 3, 0, 0, 0, 0.05);
    let exp_ovf  = gfork_decide::decide_export_imdp_choice(mdp, 2, 1, 2, 3, 9223372036854775800, 0, 10, 0.05);
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, [1], [1.0]);
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, [2], [1.0]);
    gfork_prism::mdp_begin_state(mdp); gfork_prism::mdp_add_choice_exact(mdp, 0, [3], [1.0]);
    gfork_prism::mdp_finalize(mdp);
    let targs: u8[4] = [0, 0, 1, 0];
    let pr = gfork_prism::prism_reach(mdp, targs[..], gfork_prism::PrismMode.PmaxOpt,
                                      gfork_prism::PrismConfig { cmp: gfork_prism::PrismCmp.CmpLe, threshold: 0.50, .. });
    var me = gfork_opt::MapElites {};
    gfork_opt::map_elites_init(me, 8, 2, 2, 42);
    let _ = gfork_opt::falsify_run(me, 12) { g, _sd, desc =>
        let x = if g.len > 0 { g[0] } else { 0.0 };
        if desc.len >= 2 { desc[0] = clamp(x, 0.0, 1.0); desc[1] = 0.5; }
        if x >= 0.0 { 1.0 + x } else { 1.0 }
    };
    check(choice_ok && !bad_fb && calls_unchanged && noul_ok &&
          sm_c.accepted_total > 0 && sm_c.fallbacks > 0 && sm_c.injections_caught > 0 &&
          sm_n.accepted_total > 0 && sm_n.injections_caught > 0 &&
          exp_ok && !exp_zero && !exp_ovf && gfork_prism::mdp_validate(mdp) && pr.p_hi <= 1.0 && pr.p_lo >= 0.0 &&
          gfork_opt::map_elites_bug_niches(me) == 0,
          "4b: sim_step_{choice,noul} (accepted+fallback+inj) + IMDP overflow-safe + MAP-Elites VOPR PASS");

    // 4c. `pattern_rag` LEB128 LGG graduation certificate deterministic!
    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    let r_ok = gfork_evolve::rag_init(rag, s_idx, s_lex);
    let doc_id, u_ok = gfork_evolve::rag_upsert(
        rag, s_idx, s_lex, gfork_evolve::TENANT_CLASS_A_SLOP, gfork_evolve::SHIELD_NONE,
        prof::BottleneckClass.Compute, "add_zero_elim", "x + 0", "x",
    );
    let ta: gfork_evolve::ExprNode[3] = [
        gfork_evolve::ExprNode { op: 1, a: 1, b: 2, imm: 0 },
        gfork_evolve::ExprNode { op: 0, a: -1, b: -1, imm: 10 },
        gfork_evolve::ExprNode { op: 0, a: -1, b: -1, imm: 0 },
    ];
    let tb: gfork_evolve::ExprNode[3] = [
        gfork_evolve::ExprNode { op: 1, a: 1, b: 2, imm: 0 },
        gfork_evolve::ExprNode { op: 0, a: -1, b: -1, imm: 20 },
        gfork_evolve::ExprNode { op: 0, a: -1, b: -1, imm: 0 },
    ];
    let g1 = gfork_evolve::rag_record_verified_use(rag, doc_id, ta[..], 0, tb[..], 0);
    let g2 = gfork_evolve::rag_record_verified_use(rag, doc_id, ta[..], 0, tb[..], 0);
    check(r_ok && u_ok && !g1 && g2 && rag.graduated.len == 1 && rag.graduated[0].cert_hex_len == 64,
          "4c: pattern_rag LEB128/SLEB128 LGG graduation BLAKE3 cert PASS");
}

fn cwd_posix() -> u8[>..] {
    var out = cwd();
    for i in 0..out.len {
        if out[i] == '\\' { out[i] = '/'; }
    }
    return out;
}

fn test_sm_subprograms(gbin: const u8[:], tmp_dir: const u8[:]) {
    let root = cwd_posix();
    let sm_dir = str(root[..], "/packages/gfork_sm");
    let ws_dir = str(root[..], "/packages/gfork_sm_web");

    // 1a + 1f: 1-file `#sm::machine` (Cone 1 ONLY: zero web/storage/ML!) with neuro-symbolic `Decision<bool>`
    //          detection, `.rodata` `PtrHash` verb lookup, `TRANS[S * E]`, `flow_harness_bfs` exploring
    //          `{accepted, abstained}`, TLA+ skeleton export, Z3 `--verdict`, AND `--release` `0 B` strip!
    let f_1a = str(tmp_dir, "/t_sm_cone1.goose");
    var s1a: u8[>..] = [];
    s1a.append("import std, app;\n");
    format(s1a, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1a, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\", \"fused\");\n");
    s1a.append("struct Decision<T> { value: T, abstained: bool = false }\n");
    s1a.append("enum LotPhase { Open, Reviewing, Closed }\n");
    s1a.append("enum LotCmd {\n    Bid { amt: i64 },\n    Review { d: Decision<bool> },\n    Close,\n}\n");
    s1a.append("struct LotOut { ok: bool = true, next_bid: i64 = 0 }\n");
    s1a.append("#sm::machine\n");
    s1a.append("struct LotMachine {\n    #pk id: i64 = 1,\n    phase: LotPhase = LotPhase.Open,\n    high_bid: i64 = 0,\n}\n");
    s1a.append("pure fn decide(s: const LotMachine&, cmd: LotCmd) -> LotOut\n");
    s1a.append("    requires s.high_bid >= 0\n");
    s1a.append("    ensures result.next_bid >= s.high_bid\n");
    s1a.append("{\n");
    s1a.append("    let _tl = sm::trans_lookup(LotMachine_TRANS_DEFAULT[..], LotMachine_TRANS_STRIDE, 0, 0);\n");
    s1a.append("    match cmd {\n");
    s1a.append("        .Bid b => { if s.phase == LotPhase.Open && b.amt > s.high_bid { return LotOut { ok: true, next_bid: b.amt }; } return LotOut { ok: false, next_bid: s.high_bid }; },\n");
    s1a.append("        .Review r => { return LotOut { ok: !r.d.abstained && r.d.value, next_bid: s.high_bid }; },\n");
    s1a.append("        .Close => { return LotOut { ok: s.phase != LotPhase.Closed, next_bid: s.high_bid }; },\n");
    s1a.append("    }\n}\n");
    s1a.append("pure fn evolve(s: LotMachine, out: LotOut) -> LotMachine {\n");
    s1a.append("    if !out.ok { return s; }\n");
    s1a.append("    return LotMachine { id: s.id, phase: s.phase, high_bid: out.next_bid };\n}\n");
    s1a.append("#if !BUILD_RELEASE {\n");
    s1a.append("pure fn inv_nonneg(s: const LotMachine&) -> bool { return s.high_bid >= 0 && s.high_bid <= 20; }\n");
    s1a.append("pure fn step_adapter(cur: const LotMachine&, ci: i64, accept: bool) -> sm::HarnessStep<LotMachine> {\n");
    s1a.append("    if ci < 0 { return sm::HarnessStep<LotMachine> { next: cur, status: if inv_nonneg(cur) { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } }; }\n");
    s1a.append("    var nxt = cur;\n    var ok = false;\n");
    s1a.append("    if ci == 0 && cur.phase == LotPhase.Open && cur.high_bid < 20 {\n");
    s1a.append("        let o = decide(cur, LotCmd.Bid { amt: cur.high_bid + 10 });\n");
    s1a.append("        if o.ok { nxt = evolve(cur, o); ok = true; }\n");
    s1a.append("    } else if ci == 1 && cur.phase == LotPhase.Open {\n");
    s1a.append("        let o = decide(cur, LotCmd.Review { d: Decision<bool> { value: accept, abstained: !accept } });\n");
    s1a.append("        if o.ok { nxt.phase = LotPhase.Reviewing; ok = true; }\n");
    s1a.append("    } else if ci == 2 && cur.phase != LotPhase.Closed {\n");
    s1a.append("        nxt.phase = LotPhase.Closed; ok = true;\n");
    s1a.append("    }\n");
    s1a.append("    if !ok { return sm::HarnessStep<LotMachine> { next: cur, status: sm::HARNESS_NOOP }; }\n");
    s1a.append("    return sm::HarnessStep<LotMachine> { next: nxt, status: if inv_nonneg(nxt) { sm::HARNESS_OK } else { sm::HARNESS_VIOLATION } };\n}\n");
    s1a.append("}\n");
    s1a.append("fn main() {\n");
    s1a.append("    assert(LotMachine_CMD_COUNT == 3 && LotMachine_PHASE_COUNT == 3);\n");
    s1a.append("    assert(LotMachine_HAS_NEURO_DECISION && LotMachine_NEURO_CMD_MASK == 2);\n");
    s1a.append("    assert(LotMachine_verb_id(\"bid\") == 0 && LotMachine_verb_id(\"review\") == 1 && LotMachine_verb_id(\"close\") == 2 && LotMachine_verb_id(\"nope\") == -1);\n");
    s1a.append("    assert(sm::trans_lookup(LotMachine_TRANS_DEFAULT[..], LotMachine_TRANS_STRIDE, 0, 0) == -1);\n");
    s1a.append("    let m0 = LotMachine {};\n");
    s1a.append("    let o1 = decide(m0, LotCmd.Bid { amt: 10 });\n");
    s1a.append("    assert(o1.ok && o1.next_bid == 10);\n");
    s1a.append("    #if !BUILD_RELEASE {\n");
    s1a.append("        let rep = sm::flow_harness_bfs(m0, LotMachine_CMD_COUNT, LotMachine_NEURO_CMD_MASK, 1024) { cur, ci, accept => step_adapter(cur, ci, accept) };\n");
    s1a.append("        assert(rep.ok && !rep.truncated && rep.violations == 0 && rep.states == 9 && rep.neuro_branches >= 6);\n");
    s1a.append("        let rep_trunc = sm::flow_harness_bfs(m0, LotMachine_CMD_COUNT, LotMachine_NEURO_CMD_MASK, 3) { cur, ci, accept => step_adapter(cur, ci, accept) };\n");
    s1a.append("        assert(!rep_trunc.ok && rep_trunc.truncated && rep_trunc.states == 3);\n");
    s1a.append("        let tla = LotMachine_tla_skeleton_src();\n");
    s1a.append("        assert(find_bytes(tla[..], \"MODULE LotMachine\") >= 0 && find_bytes(tla[..], \"Review\") >= 0);\n");
    s1a.append("    }\n");
    s1a.append("    print(\"OK_SM_CONE1\");\n}\n");
    let _ = write_file(f_1a[..], s1a[..]);
    let rc1a, o1a = run_cmd([gbin[..], "run", f_1a[..]]);
    check(rc1a == 0 && find_bytes(o1a[..], "OK_SM_CONE1") >= 0,
          "1a: Cone 1 #sm::machine PtrHash verbs + neuro Decision<T> FlowHarness BFS + TLA export PASS", o1a[..]);

    // 1f-z3: Standalone Z3 `--verdict=claims` proves `#sm::machine` pure decider invariant (`verdict: PASS`)!
    let f_1z = str(tmp_dir, "/t_sm_z3.goose");
    var s1z: u8[>..] = [];
    s1z.append("import std, app;\n");
    format(s1z, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1z, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\", \"fused\");\n");
    s1z.append("enum LotPhase { Open, Closed }\n");
    s1z.append("enum LotCmd { Bid { amt: i64 }, Close }\n");
    s1z.append("struct LotOut { ok: bool = true, next_bid: i64 = 0 }\n");
    s1z.append("#sm::machine struct LotMachine { #pk id: i64 = 1, phase: LotPhase = LotPhase.Open, high_bid: i64 = 0 }\n");
    s1z.append("pure fn next_high_bid(cur: i64, amt: i64, is_open: bool) -> i64\n");
    s1z.append("    requires cur >= 0\n");
    s1z.append("    ensures result >= cur\n");
    s1z.append("{ return if is_open && amt > cur { amt } else { cur }; }\n");
    s1z.append("pure fn decide(s: const LotMachine&, cmd: LotCmd) -> LotOut {\n");
    s1z.append("    let cur = if s.high_bid >= 0 { s.high_bid } else { 0 };\n");
    s1z.append("    match cmd {\n");
    s1z.append("        .Bid b => {\n");
    s1z.append("            let nb = next_high_bid(cur, b.amt, s.phase == LotPhase.Open);\n");
    s1z.append("            return LotOut { ok: nb > cur, next_bid: nb };\n        },\n");
    s1z.append("        .Close => { return LotOut { ok: s.phase == LotPhase.Open, next_bid: cur }; },\n");
    s1z.append("    }\n}\n");
    s1z.append("pure fn evolve(s: LotMachine, o: LotOut) -> LotMachine {\n");
    s1z.append("    if !o.ok { return s; }\n    return LotMachine { id: s.id, phase: s.phase, high_bid: o.next_bid };\n}\n");
    s1z.append("fn main() { let m0 = LotMachine {}; let o = decide(m0, LotCmd.Bid { amt: 10 }); let _ = evolve(m0, o); }\n");
    let _ = write_file(f_1z[..], s1z[..]);
    let rcz, oz = run_cmd([gbin[..], "check", "--verdict=claims", f_1z[..]]);
    check(rcz == 0 && find_bytes(oz[..], "verdict: PASS") >= 0,
          "1f-z3: goose check --verdict=claims proves #sm::machine pure decider invariant", oz[..]);

    // 1f-rel: `--release` strips `FlowHarness` (`LotMachine_tla_skeleton_src` absent in `--release`!).
    let f_rel_bin = str(tmp_dir, "/t_sm_rel.exe");
    let rcrel, orel = run_cmd([gbin[..], "build", "--release", f_1a[..], "-o", f_rel_bin[..]]);
    var rcrel_run: i64 = -1;
    var orel_run: u8[>..] = [];
    if rcrel == 0 {
        let av_rel: (const u8[:])[1] = [f_rel_bin[..]];
        rcrel_run, orel_run = run_cmd(av_rel[..]);
    }
    check(rcrel == 0 && rcrel_run == 0 && find_bytes(orel_run[..], "OK_SM_CONE1") >= 0,
          "1f-rel: #sm::machine --release builds & runs with FlowHarness stripped (0 B verify code)", orel[..]);

    // 1f-rel-neg: Referencing `LotMachine_tla_skeleton_src()` under `--release` MUST fail to compile (proves 0 B strip!).
    let f_rel_neg = str(tmp_dir, "/t_sm_rel_neg.goose");
    var s1rn: u8[>..] = [];
    s1rn.append("import std, app;\n");
    format(s1rn, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1rn, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\", \"fused\");\n");
    s1rn.append("enum C { Go }\n#sm::machine struct M { x: i64 = 0 }\n");
    s1rn.append("pure fn decide(s: const M&, c: C) -> i64 { let _ = c; return s.x; }\n");
    s1rn.append("fn main() { let _ = M_tla_skeleton_src(); }\n");
    let _ = write_file(f_rel_neg[..], s1rn[..]);
    let rcrn, orn = run_cmd([gbin[..], "build", "--release", f_rel_neg[..], "-o", str(tmp_dir, "/t_sm_rel_neg.exe")[..]]);
    check(rcrn != 0 && find_bytes(orn[..], "M_tla_skeleton_src") >= 0,
          "1f-rel-neg: --release strips FlowHarness/TLA symbol completely (compile-fails if called)", orn[..]);

    // 1b-neg: Impure (non-pure) `decide` compile-fails Stage-2 Axiom A3 gate!
    let f_1b = str(tmp_dir, "/t_sm_impure.goose");
    var s1b: u8[>..] = [];
    s1b.append("import std, app;\n");
    format(s1b, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1b, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1b.append("enum C { Go }\n#sm::machine struct M { x: i64 = 0 }\n");
    s1b.append("fn decide(s: const M&, c: C) -> i64 { let _ = c; print(s.x); return s.x; }\n");
    s1b.append("fn main() {}\n");
    let _ = write_file(f_1b[..], s1b[..]);
    let rc1b, o1b = run_cmd([gbin[..], "check", f_1b[..]]);
    check(rc1b != 0 && find_bytes(o1b[..], "Axiom A3") >= 0,
          "1b-neg: impure decide compile-fails Stage-2 Axiom A3 gate", o1b[..]);

    // 1c-neg: Aborting `pure fn decide` compile-fails Stage-2 Axiom A3 gate (`EF_ABORT`)!
    let f_1c = str(tmp_dir, "/t_sm_abort.goose");
    var s1c: u8[>..] = [];
    s1c.append("import std, app;\n");
    format(s1c, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1c, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1c.append("enum C { Go }\n#sm::machine struct M { x: i64 = 0 }\n");
    s1c.append("pure fn decide(s: const M&, c: C) -> i64 { let _ = c; if s.x < 0 { abort(\"boom\"); } return s.x; }\n");
    s1c.append("fn main() {}\n");
    let _ = write_file(f_1c[..], s1c[..]);
    let rc1c, o1c = run_cmd([gbin[..], "check", f_1c[..]]);
    check(rc1c != 0 && find_bytes(o1c[..], "Axiom A3") >= 0,
          "1c-neg: aborting pure decide compile-fails Stage-2 Axiom A3 gate", o1c[..]);

    // 1c2-neg: `trusted pure fn decide` compile-fails Stage-2 Axiom A3 gate (`EF_TRUSTED`)!
    let f_1c2 = str(tmp_dir, "/t_sm_trusted.goose");
    var s1c2: u8[>..] = [];
    s1c2.append("import std, app;\n");
    format(s1c2, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1c2, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1c2.append("enum C { Go }\n#sm::machine struct M { x: i64 = 0 }\n");
    s1c2.append("trusted pure fn decide(s: const M&, c: C) -> i64 { let _ = c; return s.x; }\n");
    s1c2.append("fn main() {}\n");
    let _ = write_file(f_1c2[..], s1c2[..]);
    let rc1c2, o1c2 = run_cmd([gbin[..], "check", f_1c2[..]]);
    check(rc1c2 != 0 && find_bytes(o1c2[..], "Axiom A3") >= 0,
          "1c2-neg: trusted pure decide compile-fails Stage-2 Axiom A3 gate (EF_TRUSTED)", o1c2[..]);

    // 1d-neg: `#secret` leak in 3rd return value AND `#pii` leak in `Out` compile-fail!
    let f_1d = str(tmp_dir, "/t_sm_leak_out.goose");
    var s1d: u8[>..] = [];
    s1d.append("import std, app;\n");
    format(s1d, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1d, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1d.append("enum C { Go }\nstruct BadRet3 { #secret api_key: i64 = 0 }\n");
    s1d.append("#sm::machine struct M { x: i64 = 0 }\n");
    s1d.append("pure fn decide(s: const M&, c: C) -> i64, bool, BadRet3 { let _ = c; return s.x, true, BadRet3 { api_key: s.x }; }\n");
    s1d.append("fn main() {}\n");
    let _ = write_file(f_1d[..], s1d[..]);
    let rc1d, o1d = run_cmd([gbin[..], "check", f_1d[..]]);
    check(rc1d != 0 && (find_bytes(o1d[..], "#secret") >= 0 || find_bytes(o1d[..], "holds_note") >= 0),
          "1d-neg: #secret leak in 3rd return value compile-fails", o1d[..]);

    let f_1d2 = str(tmp_dir, "/t_sm_leak_pii.goose");
    var s1d2: u8[>..] = [];
    s1d2.append("import std, app;\n");
    format(s1d2, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1d2, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1d2.append("enum C { Go }\nstruct BadPii { #pii email_id: i64 = 0 }\n");
    s1d2.append("#sm::machine struct M { x: i64 = 0 }\n");
    s1d2.append("pure fn decide(s: const M&, c: C) -> BadPii { let _ = c; return BadPii { email_id: s.x }; }\n");
    s1d2.append("fn main() {}\n");
    let _ = write_file(f_1d2[..], s1d2[..]);
    let rc1d2, o1d2 = run_cmd([gbin[..], "check", f_1d2[..]]);
    check(rc1d2 != 0 && (find_bytes(o1d2[..], "#pii") >= 0 || find_bytes(o1d2[..], "holds_note") >= 0),
          "1d2-neg: #pii leak in Out type compile-fails", o1d2[..]);

    // 1d3-neg: Generic `Box<BadSecret>` return value leaking `#secret` compile-fails!
    let f_1d3 = str(tmp_dir, "/t_sm_leak_gen.goose");
    var s1d3: u8[>..] = [];
    s1d3.append("import std, app;\n");
    format(s1d3, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1d3, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1d3.append("enum C { Go }\nstruct Box<T> { inner: T }\nstruct BadSec { #secret tok: i64 = 0 }\n");
    s1d3.append("#sm::machine struct M { x: i64 = 0 }\n");
    s1d3.append("pure fn decide(s: const M&, c: C) -> Box<BadSec> { let _ = c; return Box<BadSec> { inner: BadSec { tok: s.x } }; }\n");
    s1d3.append("fn main() {}\n");
    let _ = write_file(f_1d3[..], s1d3[..]);
    let rc1d3, o1d3 = run_cmd([gbin[..], "check", f_1d3[..]]);
    check(rc1d3 != 0 && (find_bytes(o1d3[..], "#secret") >= 0 || find_bytes(o1d3[..], "holds_note") >= 0),
          "1d3-neg: generic Box<BadSecret> return value compile-fails", o1d3[..]);

    // 1e-neg: Nested IO handle struct AND `linear Socket` inside `#sm::machine` state compile-fail Stage-2!
    let f_1e = str(tmp_dir, "/t_sm_cb.goose");
    var s1e: u8[>..] = [];
    s1e.append("import std, app;\n");
    format(s1e, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1e, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1e.append("enum C { Go }\nstruct Socket { fd: i64 = 0 }\nstruct WrapSock { sock: Socket }\n#sm::machine struct M { w: WrapSock }\n");
    s1e.append("pure fn decide(s: const M&, c: C) -> i64 { let _ = s; let _ = c; return 0; }\n");
    s1e.append("fn main() {}\n");
    let _ = write_file(f_1e[..], s1e[..]);
    let rc1e, o1e = run_cmd([gbin[..], "check", f_1e[..]]);
    check(rc1e != 0 && find_bytes(o1e[..], "IO handle/callback") >= 0,
          "1e-neg: nested IO handle inside #sm::machine state compile-fails Stage-2", o1e[..]);

    let f_1e2 = str(tmp_dir, "/t_sm_lin_io.goose");
    var s1e2: u8[>..] = [];
    s1e2.append("import std, app;\n");
    format(s1e2, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s1e2, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\")], \"run\");\n");
    s1e2.append("enum C { Go }\nstruct Socket { fd: i64 = 0 }\n#sm::machine struct M { x: i64 = 0, sock: linear Socket? }\n");
    s1e2.append("pure fn decide(s: const M&, c: C) -> i64 { let _ = c; return s.x; }\n");
    s1e2.append("fn main() {}\n");
    let _ = write_file(f_1e2[..], s1e2[..]);
    let rc1e2, o1e2 = run_cmd([gbin[..], "check", f_1e2[..]]);
    check(rc1e2 != 0 && find_bytes(o1e2[..], "IO handle/callback") >= 0,
          "1e2-neg: linear IO handle inside #sm::machine state compile-fails Stage-2", o1e2[..]);

    // 3a + 3b: Cone 3 optional `sm_web::p()` (multi-return `<M>_exec_<cmd>`, `<M>_route_<cmd>`, user-route override,
    //          truthful `stateDiagram-v2`, CRLF-safe `Last-Event-ID` SSE, `/_ops/<m>` transitive `#secret`/`#pii`
    //          & struct-level `#secret` redaction, high-bit `u64` JSON safety, escaped `prefix`, AND `ops = false` strip!).
    let f_3a = str(tmp_dir, "/t_sm_web_shell.goose");
    var s3a: u8[>..] = [];
    s3a.append("import std, app, json, web_routes, sse;\n");
    format(s3a, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s3a, "import gfork_sm_web from \"", ws_dir[..], "\";\n");
    format(s3a, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\"), sm_web::p(\"", ws_dir[..], "\"), web::p()], \"run\", \"fused\");\n");
    s3a.append("enum PayPhase { Draft, Paid }\nenum PayCmd { Charge, Refund }\n");
    s3a.append("#sm::machine\nstruct PayFlow { #pk id: i64 = 1, phase: PayPhase = PayPhase.Draft, #secret card_tok: i64 = 99991111, amount: i64 = 42, big_id: u64 = 10000000000000000000 }\n");
    s3a.append("pure fn pay_flow_decide(s: const PayFlow&, c: PayCmd) -> i64, const u8[:] { let _ = c; return s.amount, \"ok\"; }\n");
    s3a.append("#secret #sm::machine(true, \"/vault\\\"x\")\nstruct VaultFlow { #pk id: i64 = 1, raw_key: i64 = 77778888 }\n");
    s3a.append("pure fn vault_flow_decide(s: const VaultFlow&, c: PayCmd) -> i64 { let _ = c; return s.id; }\n");
    s3a.append("#sm::machine(false)\nstruct QuietFlow { #pk id: i64 = 1, x: i64 = 7 }\n");
    s3a.append("pure fn quiet_flow_decide(s: const QuietFlow&, c: PayCmd) -> i64 { let _ = c; return s.x; }\n");
    s3a.append("#web::post(\"/pay_flow/charge\") fn custom_charge(r: linear WebRes) { web_rt::text(r, 200, \"custom\"); }\n");
    s3a.append("fn main() {\n");
    s3a.append("    let pf = PayFlow {};\n");
    s3a.append("    let amt, tag_s = PayFlow_exec_charge(pf, PayCmd.Charge);\n");
    s3a.append("    assert(amt == 42 && tag_s == \"ok\");\n");
    s3a.append("    assert(PayFlow_route_charge_path() == \"/pay_flow/charge\" && PayFlow_route_charge() == \"/pay_flow/charge\");\n");
    s3a.append("    assert(PayFlow_ROUTE_Charge_OVERRIDDEN && !PayFlow_ROUTE_Refund_OVERRIDDEN);\n");
    s3a.append("    assert(PayFlow_OPS_ENABLED && PayFlow_ops_path() == \"/_ops/pay_flow\");\n");
    s3a.append("    var oj: u8[>..] = []; PayFlow_ops_json(pf, 12, 0, oj);\n");
    s3a.append("    assert(find_bytes(oj[..], \"[REDACTED]\") >= 0 && find_bytes(oj[..], \"99991111\") < 0 && find_bytes(oj[..], \"10000000000000000000\") >= 0);\n");
    s3a.append("    let vf = VaultFlow {}; var vj: u8[>..] = []; VaultFlow_ops_json(vf, 1, 0, vj);\n");
    s3a.append("    assert(find_bytes(vj[..], \"[REDACTED]\") >= 0 && find_bytes(vj[..], \"77778888\") < 0);\n");
    s3a.append("    var oh: u8[>..] = []; PayFlow_ops_html(pf, 12, 0, oh);\n");
    s3a.append("    assert(find_bytes(oh[..], \"stateDiagram-v2\") >= 0 && find_bytes(oh[..], \"99991111\") < 0);\n");
    s3a.append("    var evf: u8[>..] = []; sm_web::format_sse_state_event(12, \"pay\\r\\ndata: evil\", \"{\\\"ok\\\":true}\", evf);\n");
    s3a.append("    assert(find_bytes(evf[..], \"id: 12\\nevent: paydata: evil\\ndata: {\\\"ok\\\":true}\") >= 0);\n");
    s3a.append("    print(\"OK_SM_WEB\");\n}\n");
    let _ = write_file(f_3a[..], s3a[..]);
    let rc3a, o3a = run_cmd([gbin[..], "run", f_3a[..]]);
    check(rc3a == 0 && find_bytes(o3a[..], "OK_SM_WEB") >= 0,
          "3a: Cone 3 sm_web::p() multi-ret/override/struct-#secret/u64/CRLF-SSE/escaped-prefix PASS", o3a[..]);

    // 3b-neg: Confirm `QuietFlow` with `#sm::machine(false)` emitted ZERO `QuietFlow_ops_html`!
    let f_3b = str(tmp_dir, "/t_sm_ops_off.goose");
    var s3b: u8[>..] = [];
    s3b.append("import std, app, web_routes;\n");
    format(s3b, "import gfork_sm from \"", sm_dir[..], "\";\n");
    format(s3b, "import gfork_sm_web from \"", ws_dir[..], "\";\n");
    format(s3b, "#insert #run app::wire([sm::p(\"", sm_dir[..], "\"), sm_web::p(\"", ws_dir[..], "\")], \"run\");\n");
    s3b.append("enum C { Go }\n#sm::machine(false) struct QuietFlow { x: i64 = 1 }\n");
    s3b.append("pure fn decide(s: const QuietFlow&, c: C) -> i64 { let _ = c; return s.x; }\n");
    s3b.append("fn main() { var b: u8[>..] = []; QuietFlow_ops_html(QuietFlow {}, 1, 0, b); }\n");
    let _ = write_file(f_3b[..], s3b[..]);
    let rc3b, o3b = run_cmd([gbin[..], "check", f_3b[..]]);
    check(rc3b != 0 && find_bytes(o3b[..], "QuietFlow_ops_html") >= 0,
          "3b: #sm::machine(ops = false) strips /_ops/<m> to 0 B", o3b[..]);
}

fn main() {
    let gbin = find_goose_bin();
    let tmp_dir = str(temp_dir(), "/goose_p42c_", pid());
    let _ = make_dir(tmp_dir[..]);

    test_cone2_traps_and_flow();
    test_pre43_hooks();
    test_sm_subprograms(gbin[..], tmp_dir[..]);

    print("\nphase42c_sm_verify summary: ", g_pass, "/", g_pass + g_fail, " passed");
    if g_fail > 0 { exit(1); }
}
