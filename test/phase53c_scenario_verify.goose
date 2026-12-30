// Stage 53C (`53C-SCENARIO-SINGULARITY`): End-to-end verification suite covering:
//   1. Flat embedded TraceEvent+ev_pool in ScenarioCtx, 1-ctx verbs, ScenarioTier.Browser,
//      Antithesis always/sometimes, Reynard cause_lsn + fault_after, auto elapsed_ms/rss_delta_kib,
//      Mermaid-as-Living-Contract scenario_then_sequence, gfork.trace.v1 & gfork.receipt.v1
//   2. Flight-ring safe extract_* + doc::render_scenario_markdown + trace_ir::append_mermaid_id dedupe
//   3. Zero-C++ #platform test; auto-discovery + multi-seed swarm sweep + planted vacuity/sometimes mutants
//   4. TraceMonitor<M> bridge, weak-fairness vs unfair temporal checking, fail-closed temporal/tier,
//      and wire_models() cross-namespace disambiguation fix
//   5. tla::emit_skeleton + spec::check_annotations reconciliation + empty-body stub rejection
//   6. doc_serve --exec / --traces (doc_sec1 CAS) + hardened static fallback
//   7. Closed-loop gen-tests (@spec::scenario), studio --trace, replay REPLAY_TRACE_OUT,
//      sdlc_verify DORMANT_PROOF_ROT (scenario carve-out removed), --req=<id> receipt verification,
//      and fresh-repo unborn-HEAD scan.
import std, os, fs, proc, test, spec, trace_ir, doc, cas;

// Minimal `@spec::model` for testing `scenario_step_model<M>` & `FAIR_UNFAIR` vs `FAIR_WEAK`.
struct CounterModel {
    val: i64 = 0,
}

fn ::spec_step(s: const CounterModel&, em: spec::Emitter<CounterModel>&) {
    // Self-loop stutter at val == 0 + progress edge 0 -> 1, absorbing at 1 -> 1.
    if s.val == 0 {
        spec::emit(em, 0, CounterModel { val: 0 });
        spec::emit(em, 1, CounterModel { val: 1 });
    } else {
        spec::emit(em, 1, CounterModel { val: 1 });
    }
}

pure fn ::spec_inv(s: const CounterModel&, idx: i64) -> bool {
    let _ = idx;
    return s.val >= 0 && s.val <= 1;
}

pure fn ::spec_wit(s: const CounterModel&, idx: i64) -> bool {
    let _ = idx;
    return s.val == 1;
}

pure fn ::spec_temp(s: const CounterModel&, idx: i64, is_q: bool) -> bool {
    let _ = idx;
    return if is_q { s.val == 1 } else { s.val == 0 };
}

fn main() {
    let av = args();
    var gbin: u8[>..] = [];
    if av.len > 1 && av[1].len > 0 { gbin.append(av[1]); }
    else { resolve_goose_bin(gbin); }
    let exe_s: const u8[:] = gbin[..];

    var td: u8[>..] = [];
    assert(temp_dir(td));
    var work: u8[>..] = [];
    fs::join(work, td[..], str("gfork_p53c_scen_", pid(), "_", clock_ns())[..]);
    assert(fs::make_dirs(work[..]));
    var cas_iso: u8[>..] = [];
    fs::join(cas_iso, work[..], "cas");
    assert(fs::make_dirs(cas_iso[..]));
    defer { let _ = fs::remove_tree(work[..]); }

    var t = test::Suite {};

    // 1. Flat ScenarioCtx 1-ctx verbs, Browser tier, Reynard cause_lsn + fault_after,
    //    multi-failure preservation, auto budget, sequence contract, JSONL & CAS receipt.
    {
        var ctx = spec::ScenarioCtx {};
        spec::scenario_begin(ctx, "checkout_browser", spec::ScenarioTier.Browser, 7, "REQ-UI-1");
        spec::scenario_given(ctx, "browser", "session_open");
        spec::scenario_when(ctx, "browser", "api", "submit_order");
        let fired = spec::scenario_fault_after(ctx, "api", "submit_order", "timeout_504");
        let fired_nonadj = spec::scenario_fault_after(ctx, "browser", "session_open", "late_auth_drop");
        let not_fired = spec::scenario_fault_after(ctx, "api", "nonexistent_trigger", "noop");
        let seq_ok = spec::scenario_then_sequence(ctx, ["browser:session_open", "browser->api:submit_order", "api:timeout_504", "browser:late_auth_drop"]);
        let alw_ok = spec::scenario_always(ctx, "idempotent_retry", true);
        spec::scenario_sometimes(ctx, "recovered_504", fired);
        let some_ok = spec::scenario_verify_sometimes(ctx);
        let bud_ok = spec::scenario_budget_auto(ctx, spec::BudgetLimits { max_elapsed_ms: 60000, max_rss_delta_kib: 524288, .. });

        // Check cause_lsn on non-adjacent fault_after points directly back to `session_open` (lsn 1, NOT prev lsn 3!).
        let cause_ok = fired_nonadj && ctx.events.len >= 4 &&
                       ctx.events[2].cause_lsn == ctx.events[1].lsn && ctx.events[1].lsn == 2 &&
                       ctx.events[3].cause_lsn == ctx.events[0].lsn && ctx.events[0].lsn == 1 &&
                       ctx.events[3].lsn == 4;
        var js: u8[>..] = [];
        spec::scenario_emit_jsonl(ctx, js);
        var rk: u8[>..] = [];
        let put_ok = spec::scenario_put_receipt(ctx, "REQ-UI-1", rk, work[..]);
        var rec: u8[>..] = [];
        let get_ok = cas::get_receipt(rk[..], rec, work[..]) && cas::verify_receipt(rec[..], true, rk[..]);

        // Planted mutants: bad sequence order, exceeded budget, 2nd failure preserved in fail_msg.
        var bad = spec::ScenarioCtx {};
        spec::scenario_begin(bad, "mut_fail", spec::ScenarioTier.Sim, 1);
        spec::scenario_when(bad, "a", "b", "step1");
        let bad_seq = spec::scenario_then_sequence(bad, ["a->b:step1", "b->c:missing_step"]);
        let bad_bud = spec::scenario_then_budget(bad, spec::BudgetSnapshot { elapsed_ms: 500, .. },
                                                 spec::BudgetLimits { max_elapsed_ms: 10, .. });
        let multi_fail = bad.failed == 2 && test::contains(bad.fail_msg[..], "missing_step") &&
                         test::contains(bad.fail_msg[..], "budget exceeded");

        test::check(t, "1_flat_scenario_ctx_verbs_reynard_budget_mermaid_receipt",
                    fired && !not_fired && seq_ok && alw_ok && some_ok && bud_ok && cause_ok &&
                    spec::scenario_ok(ctx) && ctx.swarm_mask != 0 &&
                    spec::tier_name(ctx.tier) == "browser" &&
                    test::contains(js[..], "\"schema\":\"gfork.trace.v1\"") &&
                    test::contains(js[..], "\"tier\":\"browser\"") &&
                    put_ok && get_ok && !bad_seq && !bad_bud && multi_fail,
                    str("fired=", fired, " seq=", seq_ok, " cause=", cause_ok, " put=", put_ok,
                        " get=", get_ok, " mf=", multi_fail, " err=", ctx.fail_msg[..]));
    }

    // 2. Flight-ring safe `extract_*` + `doc::render_scenario_markdown` + `trace_ir::append_mermaid_id` dedupe.
    {
        var ring = trace_ir::TraceLog {};
        trace_ir::init_flight_ring(ring, 16);
        for i in 0..24 {
            let k = if (i % 5) == 0 { trace_ir::EventKind.Fault } else { trace_ir::EventKind.Call };
            let a: const u8[:] = if (i % 2) == 0 { "end" } else { "svc-1" };
            trace_ir::record(ring, (i + 1) as! u64, (i + 1) as! u64, 1, (i + 1) as! u64, k, a, "db node", "op");
        }
        var f_idxs: i64[>..] = [];
        spec::extract_by_kind(ring, trace_ir::EventKind.Fault, f_idxs);
        var a_idxs: i64[>..] = [];
        spec::extract_by_actor(ring, "end", a_idxs);
        let fc = spec::extract_fault_count(ring);
        var md: u8[>..] = [];
        doc::render_scenario_markdown("ring_scen", "sim", ring, md);
        var mmd: u8[>..] = [];
        doc::render_trace_mermaid("ring_scen", ring, mmd);
        // Ring holds last 16 events (indices 8..23): faults at 10,15,20 -> 3; actor "end" -> 8.
        // Mermaid IDs sanitize reserved `"end"` -> `"p_end"` and `"db node"` -> `"db_node"`.
        test::check(t, "2_flight_ring_extract_and_doc_mermaid_dedupe",
                    trace_ir::event_count(ring) == 16 && f_idxs.len == 3 && fc == 3 && a_idxs.len == 8 &&
                    test::contains(md[..], "| 16 |") && !test::contains(md[..], "| 17 |") &&
                    test::contains(mmd[..], "p_end->>db_node: op") && test::contains(mmd[..], "svc_1->>db_node: op"),
                    str("n=", trace_ir::event_count(ring), " fi=", f_idxs.len, " fc=", fc, " ai=", a_idxs.len));
    }

    // 3. Zero-C++ `#platform test;` auto-discovery + multi-seed Antithesis sweep + planted mutants.
    var auto_f: u8[>..] = [];
    fs::join(auto_f, work[..], "auto_scen.goose");
    var tr_dir: u8[>..] = [];
    fs::join(tr_dir, work[..], "traces");
    {
        assert(write_file(auto_f[..], str(
            "#platform test;\nimport std, spec;\n\n",
            "@spec::scenario(\"auto_swarm\", \"sim\", 8, \"REQ-AUTO-1\")\n",
            "fn sc_swarm(ctx: spec::ScenarioCtx&) {\n",
            "    spec::scenario_given(ctx, \"node\", \"boot\");\n",
            "    spec::scenario_when(ctx, \"client\", \"node\", \"write\");\n",
            "    let _ = spec::scenario_always(ctx, \"seed_pos\", ctx.seed >= 1);\n",
            "    spec::scenario_sometimes(ctx, \"hit_seed_3\", ctx.seed == 3);\n",
            "}\n")[..]));
        var o1: u8[>..] = []; var e1: u8[>..] = [];
        let env1 = str("GOOSE_SCENARIO_TRACE_DIR=", tr_dir[..], "\0GOOSE_CAS_DIR=", cas_iso[..], "\0");
        let r1 = proc::run_args([exe_s, "run", auto_f[..]], o1, e1, "", env1[..]);

        // Mutant A: unreached `sometimes` across 4 seeds MUST FAIL!
        var mut_some: u8[>..] = []; fs::join(mut_some, work[..], "mut_some.goose");
        assert(write_file(mut_some[..], str(
            "#platform test;\nimport std, spec;\n\n",
            "@spec::scenario(\"never_some\", \"sim\", 4)\n",
            "fn sc_bad_some(ctx: spec::ScenarioCtx&) {\n",
            "    let _ = spec::scenario_then(ctx, \"ok\", true);\n",
            "    spec::scenario_sometimes(ctx, \"impossible\", false);\n",
            "}\n")[..]));
        var o2: u8[>..] = []; var e2: u8[>..] = [];
        let r2 = proc::run_args([exe_s, "run", mut_some[..]], o2, e2);

        // Mutant B: 0-`then` vacuous scenario MUST FAIL!
        var mut_vac: u8[>..] = []; fs::join(mut_vac, work[..], "mut_vac.goose");
        assert(write_file(mut_vac[..], str(
            "#platform test;\nimport std, spec;\n\n",
            "@spec::scenario(\"vacuous\", \"sim\")\n",
            "fn sc_vac(ctx: spec::ScenarioCtx&) {\n",
            "    spec::scenario_given(ctx, \"a\", \"only_given\");\n",
            "}\n")[..]));
        var o3: u8[>..] = []; var e3: u8[>..] = [];
        let r3 = proc::run_args([exe_s, "run", mut_vac[..]], o3, e3);

        // Mutant C (Audit P0 #1): `#platform test;` MUST fail closed on bad tier/seeds/signature!
        var mut_sig: u8[>..] = []; fs::join(mut_sig, work[..], "mut_sig.goose");
        assert(write_file(mut_sig[..], str(
            "#platform test;\nimport std, spec;\n\n",
            "@spec::scenario(\"bad_sig\", \"mars\", 0)\n",
            "fn sc_bad(x: i64) { let _ = x; }\n")[..]));
        var o4: u8[>..] = []; var e4: u8[>..] = [];
        let r4 = proc::run_args([exe_s, "check", mut_sig[..]], o4, e4);

        var tr_file: u8[>..] = []; fs::join(tr_file, tr_dir[..], "auto_swarm.jsonl");
        test::check(t, "3_platform_test_autodiscovery_multiseed_and_vacuity_mutants",
                    r1 == 0 && test::contains(o1[..], "PASS: test_spec_scenarios") && file_exists(tr_file[..]) &&
                    r2 != 0 && test::contains(str(o2[..], e2[..])[..], "never reached") &&
                    r3 != 0 && test::contains(str(o3[..], e3[..])[..], "0 assertions") &&
                    r4 != 0,
                    str("r1=", r1, " o1=", o1[..], " e1=", e1[..], " r2=", r2, " o2=", o2[..], " r3=", r3, " r4=", r4));
    }

    // 4. `TraceMonitor<M>` bridge, `FAIR_UNFAIR` vs `FAIR_WEAK` vs `FAIR_STRONG`, fail-closed
    //    `@spec::temporal` / `@spec::scenario` tier, and `wire_models()` disambiguation fix.
    {
        var mon = spec::TraceMonitor<CounterModel> { cur: CounterModel { val: 0 } };
        spec::trace_init(mon, CounterModel { val: 0 }, ["bounds"]);
        var em = spec::Emitter<CounterModel> {};
        var mctx = spec::ScenarioCtx {};
        spec::scenario_begin(mctx, "mon_bridge", spec::ScenarioTier.Model, 1);
        let step_ok = spec::scenario_step_model(mctx, mon, em, CounterModel { val: 1 }, "impl", "inc", ["bounds"]);
        let step_bad = spec::scenario_step_model(mctx, mon, em, CounterModel { val: 0 }, "impl", "illegal_dec", ["bounds"]);

        // Weak fairness passes stutter self-loop 0->0 + progress 0->1; Unfair fails it; Strong fails closed.
        let inits: CounterModel[1] = [CounterModel { val: 0 }];
        let acts: (const u8[:])[2] = ["stutter", "inc"];
        let invs: (const u8[:])[1] = ["bounds"];
        let wits: (const u8[:])[1] = ["done"];
        var rep_unfair = spec::VerifyReport {};
        let t_unfair: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "L", kind: spec::TEMP_LEADSTO, fairness: spec::FAIR_UNFAIR }];
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], t_unfair[..], spec::VerifyOpts { progress_every: 0, .. }, rep_unfair);
        var rep_weak = spec::VerifyReport {};
        let t_weak: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "L", kind: spec::TEMP_LEADSTO, fairness: spec::FAIR_WEAK }];
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], t_weak[..], spec::VerifyOpts { progress_every: 0, .. }, rep_weak);
        var rep_strong = spec::VerifyReport {};
        let t_strong: spec::TemporalDesc[1] = [spec::TemporalDesc { name: "L", kind: spec::TEMP_LEADSTO, fairness: spec::FAIR_STRONG }];
        spec::verify_exact(inits[..], acts[..], invs[..], wits[..], t_strong[..], spec::VerifyOpts { progress_every: 0, .. }, rep_strong);

        // Compile-fail on invalid temporal kind & invalid scenario tier.
        var bad_meta: u8[>..] = []; fs::join(bad_meta, work[..], "bad_meta.goose");
        assert(write_file(bad_meta[..], str(
            "import std, spec;\n#import spec;\n",
            "@spec::temporal(\"BogusKind\", \"Weak\") pure fn t1() -> bool = true;\n",
            "@spec::scenario(\"bad_t\", \"mars\") fn s1(ctx: spec::ScenarioCtx&) { let _ = ctx; }\n",
            "#check #run spec::check_annotations();\nfn main() {}\n")[..]));
        var obm: u8[>..] = []; var ebm: u8[>..] = [];
        let rbm = proc::run_args([exe_s, "check", bad_meta[..]], obm, ebm);
        let bm_msg = str(obm[..], ebm[..]);

        // `wire_models()` disambiguation: user defines `State_verify` for `ns_a::State`, second model `ns_b::State` MUST still synthesize `::ns_b_State_verify`!
        var nsa_f: u8[>..] = []; fs::join(nsa_f, work[..], "ns_a.goose");
        var nsb_f: u8[>..] = []; fs::join(nsb_f, work[..], "ns_b.goose");
        var dis_f: u8[>..] = []; fs::join(dis_f, work[..], "disambig.goose");
        assert(write_file(nsa_f[..], "namespace ns_a;\nimport std, spec;\n@spec::model struct State { x: i64 = 0 }\n@spec::action fn step(s: State&) -> bool { s.x = 1; return true; }\n"));
        assert(write_file(nsb_f[..], "namespace ns_b;\nimport std, spec;\n@spec::model struct State { y: i64 = 0 }\n@spec::action fn step(s: State&) -> bool { s.y = 1; return true; }\n"));
        assert(write_file(dis_f[..], str(
            "import std, spec, .ns_a, .ns_b;\n#import spec;\n",
            "fn ::State_verify(rep: spec::VerifyReport&) { rep.ok = true; }\n",
            "#insert(whole_program, assemble) #run spec::wire_models();\n",
            "fn main() { var r = spec::VerifyReport {}; ::ns_b__State_verify(r); assert(r.ok); }\n")[..]));
        var odis: u8[>..] = []; var edis: u8[>..] = [];
        let rdis = proc::run_args([exe_s, "run", dis_f[..]], odis, edis);

        test::check(t, "4_trace_monitor_fairness_fail_closed_and_wire_disambig",
                    step_ok && !step_bad && mctx.failed == 1 &&
                    !rep_unfair.ok && rep_weak.ok && !rep_strong.ok &&
                    rep_strong.failed_kind[..] == "temporal_unsupported_fairness" &&
                    rbm != 0 && test::contains(bm_msg, "unknown kind") && test::contains(bm_msg, "invalid tier") &&
                    rdis == 0,
                    str("step=", step_ok, "/", step_bad, " unfair=", rep_unfair.ok, " weak=", rep_weak.ok,
                        " strong=", rep_strong.failed_kind[..], " rbm=", rbm, " rdis=", rdis, " edis=", edis[..]));
    }

    // 5. `tla::emit_skeleton` + `spec::check_annotations()` reconciliation & empty-body stub rejection.
    {
        let sk_spec = "---- MODULE Skel ----\\nVARIABLE phase\\nInit == phase = \\\"Idle\\\"\\nGo == phase = \\\"Idle\\\" /\\\\ phase' = \\\"Done\\\"\\nNext == Go\\n====\\n";
        var sk_good: u8[>..] = []; fs::join(sk_good, work[..], "sk_good.goose");
        assert(write_file(sk_good[..], str(
            "import std, spec, tla;\n#import spec, tla;\n",
            "#insert #run tla::emit_skeleton(\"", sk_spec, "\", \"Skel\");\n",
            "@spec::refines(\"Skel::Go\")\nfn impl_go() -> bool { return Skel_guard(Skel_Phase.Idle, Skel_Action.Go); }\n",
            "#check #run spec::check_annotations();\nfn main() { assert(impl_go()); }\n")[..]));
        var og: u8[>..] = []; var eg: u8[>..] = [];
        let rg = proc::run_args([exe_s, "run", sk_good[..]], og, eg);

        var sk_vac: u8[>..] = []; fs::join(sk_vac, work[..], "sk_vac.goose");
        assert(write_file(sk_vac[..], str(
            "import std, spec, tla;\n#import spec, tla;\n",
            "#insert #run tla::emit_skeleton(\"", sk_spec, "\", \"Skel\");\n",
            "@spec::refines(\"Skel::Go\")\nfn empty_stub() {}\n",
            "fn main() {}\n")[..]));
        var ov: u8[>..] = []; var ev: u8[>..] = [];
        let rv = proc::run_args([exe_s, "check", sk_vac[..]], ov, ev);
        let vm = str(ov[..], ev[..]);
        test::check(t, "5_tla_skeleton_check_annotations_and_empty_stub_reject",
                    rg == 0 && rv != 0 && test::contains(vm, "vacuous empty body"),
                    str("rg=", rg, " eg=", eg[..], " rv=", rv, " vm=", vm));
    }

    // 6. `tools/doc_serve.goose`: `--exec` / `--traces` (`doc_sec1` CAS) + hardened static fallback.
    {
        var doc_out_exec: u8[>..] = []; fs::join(doc_out_exec, work[..], "doc_exec");
        var od1: u8[>..] = []; var ed1: u8[>..] = [];
        let rd1 = proc::run_args([exe_s, "run", "tools/doc_serve.goose", "--", "--build", auto_f[..], "--out", doc_out_exec[..], "--exec"], od1, ed1);
        var md_exec: u8[>..] = [];
        let _ = read_file(str(doc_out_exec[..], "/spec.md")[..], md_exec);

        // Static fallback with `/* */` comment, tier, expression arg `op.key`, and `scenario_then`.
        var stat_f: u8[>..] = []; fs::join(stat_f, work[..], "stat_doc.goose");
        assert(write_file(stat_f[..], str(
            "/* @spec::scenario(\"commented_out\", \"sim\")\n  spec::scenario_fault(ctx, \"bad\", \"ignored\"); */\n",
            "@spec::scenario(\"expr_scen\", \"live\")\n",
            "fn sc(ctx: spec::ScenarioCtx&) {\n",
            "  spec::scenario_when(ctx, \"client\", \"node\", op.key);\n",
            "  let _ = spec::scenario_then(ctx, \"holds\", true);\n",
            "}\n")[..]));
        var doc_out_st: u8[>..] = []; fs::join(doc_out_st, work[..], "doc_stat");
        var od2: u8[>..] = []; var ed2: u8[>..] = [];
        let rd2 = proc::run_args([exe_s, "run", "tools/doc_serve.goose", "--", "--build", stat_f[..], "--out", doc_out_st[..]], od2, ed2);
        var md_st: u8[>..] = [];
        let _ = read_file(str(doc_out_st[..], "/spec.md")[..], md_st);

        // Audit P0 #6 + P1 #6: `--exec` on a `sometimes`-failing scenario MUST NOT print PASS; empty `--traces` MUST fail closed!
        var mut_some2: u8[>..] = []; fs::join(mut_some2, work[..], "mut_some.goose");
        var doc_out_fail: u8[>..] = []; fs::join(doc_out_fail, work[..], "doc_fail");
        var od3: u8[>..] = []; var ed3: u8[>..] = [];
        let _ = proc::run_args([exe_s, "run", "tools/doc_serve.goose", "--", "--build", mut_some2[..], "--out", doc_out_fail[..], "--exec"], od3, ed3);
        var md_fail: u8[>..] = [];
        let _ = read_file(str(doc_out_fail[..], "/spec.md")[..], md_fail);
        var empty_tr: u8[>..] = []; fs::join(empty_tr, work[..], "empty_tr");
        assert(fs::make_dirs(empty_tr[..]));
        var od4: u8[>..] = []; var ed4: u8[>..] = [];
        let rd4 = proc::run_args([exe_s, "run", "tools/doc_serve.goose", "--", "--build", stat_f[..], "--out", doc_out_st[..], "--traces", empty_tr[..]], od4, ed4);

        test::check(t, "6_doc_serve_exec_traces_and_hardened_static_fallback",
                    rd1 == 0 && test::contains(md_exec[..], "**Execution Verdict:** `PASS`") &&
                    !test::contains(md_exec[..], "UNEXECUTED") && test::contains(md_exec[..], "| Then |") &&
                    rd2 == 0 && test::contains(md_st[..], "UNEXECUTED") &&
                    !test::contains(md_st[..], "commented_out") &&
                    test::contains(md_st[..], "(tier: `live`)") &&
                    test::contains(md_st[..], "op.key") && test::contains(md_st[..], "then holds") &&
                    !test::contains(md_fail[..], "**Execution Verdict:** `PASS`") &&
                    test::contains(md_fail[..], "**Execution Verdict:** `FAIL`") &&
                    rd4 != 0,
                    str("rd1=", rd1, " ed1=", ed1[..], " rd2=", rd2, " rd4=", rd4, " md_fail=", md_fail[..]));
    }

    // 7. Closed-loop `gen-tests` (runnable `@spec::scenario`), `studio --trace`,
    //    `sdlc_verify` DORMANT_PROOF_ROT + `--req=<id>` receipt gate + fresh-repo unborn HEAD.
    {
        // 7a. `gfork_tla gen-tests --lang goose` emits real runnable `@spec::scenario`.
        var sp_f: u8[>..] = []; fs::join(sp_f, work[..], "Tiny.tla");
        var cf_f: u8[>..] = []; fs::join(cf_f, work[..], "Tiny.cfg");
        var gt_f: u8[>..] = []; fs::join(gt_f, work[..], "tiny_mbt.goose");
        assert(write_file(sp_f[..], "---- MODULE Tiny ----\nEXTENDS Naturals\nVARIABLE x\nInit == x = 0\nInc == x < 2 /\\ x' = x + 1\nReset == x = 2 /\\ x' = 0\nNext == Inc \\/ Reset\n====\n"));
        assert(write_file(cf_f[..], "INIT Init\nNEXT Next\n"));
        var ogt: u8[>..] = []; var egt: u8[>..] = [];
        let rgt = proc::run_args([exe_s, "tla", "gen-tests", "--lang", "goose", "--out", gt_f[..], sp_f[..], cf_f[..]], ogt, egt);
        var gt_src: u8[>..] = [];
        let _ = read_file(gt_f[..], gt_src);
        var ogtr: u8[>..] = []; var egtr: u8[>..] = [];
        let rgtr = if rgt == 0 { proc::run_args([exe_s, "run", gt_f[..]], ogtr, egtr) } else { 1 };

        // 7b. `goose tla studio --trace <auto_swarm.jsonl> --dump-html` + fail-closed missing trace!
        var tr_file: u8[>..] = []; fs::join(tr_file, tr_dir[..], "auto_swarm.jsonl");
        var ost: u8[>..] = []; var est: u8[>..] = [];
        let rst = proc::run_args([exe_s, "tla", "studio", "--trace", tr_file[..], "--dump-html"], ost, est);
        var ost_bad: u8[>..] = []; var est_bad: u8[>..] = [];
        let rst_bad = proc::run_args([exe_s, "tla", "studio", "--trace", str(work[..], "/no_such.jsonl")[..], "--dump-html"], ost_bad, est_bad);

        // 7c. `sdlc_verify`: DORMANT_PROOF_ROT catches unwired `@spec::scenario` & passes wired `auto_f`;
        //     `--req=REQ-AUTO-1` passes (isolated CAS!), `--req=REQ-MISSING-999` & spoofed comment fail closed;
        //     fresh `git init` unborn-HEAD `--diff-base=HEAD` works!
        var dorm_f: u8[>..] = []; fs::join(dorm_f, work[..], "dormant_scen.goose");
        assert(write_file(dorm_f[..], str(
            "import std, spec;\n",
            "@spec::scenario(\"orphan_scen\", \"sim\")\n",
            "fn orphan_scen(ctx: spec::ScenarioCtx&) { let _ = spec::scenario_then(ctx, \"x\", true); }\n",
            "fn main() {}\n")[..]));
        var odrm: u8[>..] = []; var edrm: u8[>..] = [];
        let rdrm = proc::run_args([exe_s, "run", "tools/sdlc_verify.goose", "--", "--anomaly-joins", dorm_f[..]], odrm, edrm);
        let drm_msg = str(odrm[..], edrm[..]);

        var owired: u8[>..] = []; var ewired: u8[>..] = [];
        let rwired = proc::run_args([exe_s, "run", "tools/sdlc_verify.goose", "--", "--anomaly-joins", auto_f[..]], owired, ewired);

        let cas_env = str("GOOSE_CAS_DIR=", cas_iso[..], "\0");
        var oreq_ok: u8[>..] = []; var ereq_ok: u8[>..] = [];
        let rreq_ok = proc::run_args([exe_s, "run", "tools/sdlc_verify.goose", "--", "--tier=1", "--req=REQ-AUTO-1", auto_f[..]], oreq_ok, ereq_ok, "", cas_env[..]);
        var oreq_no: u8[>..] = []; var ereq_no: u8[>..] = [];
        let rreq_no = proc::run_args([exe_s, "run", "tools/sdlc_verify.goose", "--", "--tier=1", "--format=agent", "--req=REQ-MISSING-999", auto_f[..]], oreq_no, ereq_no, "", cas_env[..]);

        var spoof_f: u8[>..] = []; fs::join(spoof_f, work[..], "spoof_req.goose");
        assert(write_file(spoof_f[..], "/* @spec::scenario(\"auto_swarm\", \"sim\", 1, \"REQ-AUTO-1\") */\nfn main() {}\n"));
        var ospf: u8[>..] = []; var espf: u8[>..] = [];
        let rspf = proc::run_args([exe_s, "run", "tools/sdlc_verify.goose", "--", "--tier=1", "--req=REQ-AUTO-1", spoof_f[..]], ospf, espf, "", cas_env[..]);

        // Fresh empty git repo (unborn HEAD) with 1 clean .goose file -> `--diff-base=HEAD` must NOT crash exit 128!
        var fresh_repo: u8[>..] = []; fs::join(fresh_repo, work[..], "fresh_repo");
        assert(fs::make_dirs(fresh_repo[..]));
        var f_init_o: u8[>..] = []; var f_init_e: u8[>..] = [];
        let _ = proc::run_args(["git", "init", "-q"], f_init_o, f_init_e, fresh_repo[..]);
        var f_app: u8[>..] = []; fs::join(f_app, fresh_repo[..], "hello.goose");
        assert(write_file(f_app[..], "fn main() {\n    print(\"ok\");\n}\n"));
        var sdlc_abs: u8[>..] = [];
        let _ = fs::abs(sdlc_abs, "tools/sdlc_verify.goose");
        var gbin_abs: u8[>..] = [];
        let _ = fs::abs(gbin_abs, exe_s);
        var ofr: u8[>..] = []; var efr: u8[>..] = [];
        let fr_av: (const u8[:])[6] = [gbin_abs[..], "run", sdlc_abs[..], "--", "--tier=1", "--diff-base=HEAD"];
        let rfr = proc::run_args(fr_av[..], ofr, efr, fresh_repo[..]);

        test::check(t, "7_gen_tests_studio_trace_and_sdlc_verify_closed_loop",
                    rgt == 0 && test::contains(gt_src[..], "@spec::scenario(") &&
                    !test::contains(gt_src[..], "// @spec::scenario") && rgtr == 0 &&
                    rst == 0 && test::contains(ost[..], "AnimView SVG") && test::contains(ost[..], "oklch(") &&
                    rst_bad != 0 &&
                    rdrm != 0 && test::contains(drm_msg, "DORMANT_PROOF_ROT") && test::contains(drm_msg, "orphan_scen") &&
                    rwired == 0 &&
                    rreq_ok == 0 && rreq_no != 0 && test::contains(oreq_no[..], "FAIL REQ_UNVERIFIED") &&
                    rspf != 0 &&
                    rfr == 0 && test::contains(ofr[..], "files=1"),
                    str("rgt=", rgt, " rgtr=", rgtr, " rst=", rst, "/", rst_bad,
                        " rdrm=", rdrm, " rwired=", rwired, " req=", rreq_ok, "/", rreq_no,
                        " rspf=", rspf, " rfr=", rfr, " ofr=", ofr[..], " efr=", efr[..]));
    }

    // 8. `tools/replay.goose` auto-wired `@spec::scenario(ctx)` preserving lsn/key/val + `REPLAY_TRACE_OUT`.
    {
        var orp: u8[>..] = []; var erp: u8[>..] = [];
        let rrp = proc::run_args([exe_s, "run", "tools/replay.goose", "--", "--selftest"], orp, erp);
        test::check(t, "8_replay_scenario_autowired_lsn_key_val_and_trace_out",
                    rrp == 0 && test::contains(orp[..], "REPLAY_SELFTEST: PASS"),
                    str("rrp=", rrp, " out=", orp[..], " err=", erp[..]));
    }

    let failed = t.failed;
    test::finish(t, "phase53c_scenario_verify");
    if failed != 0 { exit(1); }
}
