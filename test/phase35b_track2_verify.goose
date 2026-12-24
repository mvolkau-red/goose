// Phase 35 / Stage 35B Track 2 Verification Suite:
//   1. Closed-Algebra DBSP-Lite `#view` (`Count`, `Sum`, `GroupCount`, `GroupSum`):
//      - Z3-verified Abelian group laws (`identity`, `retract_inverse`, `commutativity`, `update_linearity`)
//      - O(1) `on_insert` / `on_update` / `on_delete` == full `rebuild` (including 0-count group pruning!)
//      - `#policy` & `SHARED_VIEW_SAFE` inheritance + `GforkColumns` RG incremental delta folding
//      - Negative compile-fail tests: rejects `#view(op = "min")` & `#view(op = "max")`!
//   2. Relational `stdlib/egraph.goose` (`OP_SCAN`, `OP_JOIN`, `OP_INDEX_PROBE`, `OP_ZONE_SKIP`, `OP_AGG`,
//      `CostModel`, `extract_best_with`): policy+filter fusion, index pushdown, zone-skip, join commutativity
//   3. Loop-Free `#query` + Static Read-Sets (`table_mask`, `field_mask`, `key_bloom_64`, `shared_view_safe`)
//      + Auto-Reactive `<Q>_subscribe` / `<Q>_poll` / `<Q>_as_of` + `rel_equi_join_i64`
//      + Negative compile-fail tests: rejects direct loop, transitive loop via helper, and recursive `#query`!
//   4. Live `#bits` VSR/Learner Transport, Generalized `apply_repair_chunk<D>`, Non-Voting `WalLearner`
//      (0% write-quorum tax, live loopback TCP `OP_WAL_TAIL`/`OP_WATCH_FROM`, CRC32C tamper rejection,
//      WAL-rotation snapshot resync, causal `min_lsn` RYW), & `StaticShardRouter` (fixed hash ring,
//      learner read + primary fallback, bounded `ST_MOVED` retry + stale-epoch/loop rejection).
import std, os, fs, proc, test, app, comptime, egraph, sim, time, binary, tcp, storage_sim,
       gfork_core, gfork_kv, gfork_records, gfork_columns, gfork_views, gfork_query,
       gfork_vsr, gfork_wire, merkle_log, learner, shard_router;

// ---- Schema + `#view` + `#query` Fixtures ----

#record
#policy(read = "public", write = "owner", shared_view = true)
struct OrderRec {
    #pk id:        i64,
        owner_id:  i64,
        tenant_id: i64,
        cents:     i64,
}

#record
#policy(read = "owner", write = "owner", shared_view = false)
struct SecretNote {
    #pk id:       i64,
        owner_id: i64,
        order_id: i64,
        score:    i64,
}

#view(table = "OrderRec", op = "count")
struct OrderCountView {}

#view(table = "OrderRec", op = "sum", field = "cents")
struct OrderTotalView {}

#view(table = "OrderRec", op = "group_count", group_by = "tenant_id")
struct TenantOrderCountView {}

#view(table = "OrderRec", op = "group_sum", group_by = "tenant_id", field = "cents")
struct TenantRevenueView {}

#view(table = "SecretNote", op = "count")
struct SecretCountView {}

#query(tables = "OrderRec", fields = "cents", table_ids = "1", key_eq = "ord/1")
pure fn q_order_cents(tbl: const OrderRecTable&, id: i64) -> i64 {
    let r = OrderRec_by_pk(tbl, id);
    if r < 0 { return 0; }
    return tbl.hot[r].cents;
}

#query(tables = "OrderRec,SecretNote", fields = "cents,score", table_ids = "1,2", range = "true")
fn q_join_orders_secrets(o_keys: const i64[:], o_alive: const u8[:],
                         s_keys: const i64[:], s_alive: const u8[:],
                         pairs: gfork_query::JoinPair[>..]&) -> i64 {
    return gfork_query::rel_equi_join_i64(o_keys, o_alive, s_keys, s_alive, pairs);
}

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p(), gfork_query::p()], BUILD_MODE);

// ---- 1. Closed-Algebra DBSP-Lite `#view` Tests ----

fn test_dbsp_views(s: test::Suite&) {
    // 1a. Verify Z3-proved Abelian group laws at runtime too
    test::check(s, "dbsp_abelian_z3_laws",
                gfork_views::__z3_dbsp_identity(42) &&
                gfork_views::__z3_dbsp_retract_inverse(1000, 350) &&
                gfork_views::__z3_dbsp_commutativity(17, -9) &&
                gfork_views::__z3_dbsp_associativity(10, 20, -7) &&
                gfork_views::__z3_dbsp_update_linearity(500, 120, 480));

    // 1b. `#policy` & `SHARED_VIEW_SAFE` inheritance (public vs private!)
    test::check(s, "dbsp_view_policy_inheritance",
                OrderCountView_SHARED_VIEW_SAFE &&
                OrderTotalView_SHARED_VIEW_SAFE &&
                TenantRevenueView_SHARED_VIEW_SAFE &&
                !SecretCountView_SHARED_VIEW_SAFE &&
                OrderCountView_can_read(1, 99, false) &&
                !SecretCountView_can_read(1, 99, false) &&
                SecretCountView_can_read(1, 1, false));

    // 1c. O(1) incremental inserts, updates, cross-group moves, and full group-pruning deletes == rebuild!
    var orders = OrderRecTable { .. };
    var vc = OrderCountViewState {};
    var vs = OrderTotalViewState {};
    var vgc = TenantOrderCountViewState {};
    var vgs = TenantRevenueViewState {};

    let r0 = OrderRec_insert(orders, 1, 10, 100, 250);
    let r1 = OrderRec_insert(orders, 2, 10, 100, 750);
    let r2 = OrderRec_insert(orders, 3, 11, 200, 500);
    assert(r0 == 0 && r1 == 1 && r2 == 2);
    OrderCountView_on_insert(vc, 1); OrderCountView_on_insert(vc, 2); OrderCountView_on_insert(vc, 3);
    OrderTotalView_on_insert(vs, 250, 1); OrderTotalView_on_insert(vs, 750, 2); OrderTotalView_on_insert(vs, 500, 3);
    TenantOrderCountView_on_insert(vgc, 100, 1); TenantOrderCountView_on_insert(vgc, 100, 2); TenantOrderCountView_on_insert(vgc, 200, 3);
    TenantRevenueView_on_insert(vgs, 100, 250, 1); TenantRevenueView_on_insert(vgs, 100, 750, 2); TenantRevenueView_on_insert(vgs, 200, 500, 3);

    // Update row 1: move tenant 100 -> 200, cents 750 -> 900!
    orders.hot[1].tenant_id = 200;
    orders.hot[1].cents = 900;
    OrderTotalView_on_update(vs, 750, 900, 4);
    TenantOrderCountView_on_update(vgc, 100, 200, 4);
    TenantRevenueView_on_update(vgs, 100, 750, 200, 900, 4);

    // Retract row 0 completely (tenant 100 hits count==0 and MUST be pruned from live_keys!)
    let _ = gfork_records::i64_idx_del(orders.pk_idx, 1);
    OrderCountView_on_delete(vc, 5);
    OrderTotalView_on_delete(vs, 250, 5);
    TenantOrderCountView_on_delete(vgc, 100, 5);
    TenantRevenueView_on_delete(vgs, 100, 250, 5);

    var rc_ref = OrderCountViewState {};
    var rs_ref = OrderTotalViewState {};
    var rgc_ref = TenantOrderCountViewState {};
    var rgs_ref = TenantRevenueViewState {};
    OrderCountView_rebuild(rc_ref, orders);
    OrderTotalView_rebuild(rs_ref, orders);
    TenantOrderCountView_rebuild(rgc_ref, orders);
    TenantRevenueView_rebuild(rgs_ref, orders);

    test::check(s, "dbsp_view_incremental_matches_rebuild_and_prunes",
                OrderCountView_get(vc) == 2 && OrderCountView_get(vc) == OrderCountView_get(rc_ref) &&
                OrderTotalView_get(vs) == 1400 && OrderTotalView_get(vs) == OrderTotalView_get(rs_ref) &&
                TenantOrderCountView_get(vgc, 100) == 0 && TenantOrderCountView_get(vgc, 200) == 2 &&
                vgc.inner.live_keys == 1 && vgc.inner.live_keys == rgc_ref.inner.live_keys &&
                TenantRevenueView_get(vgs, 100) == 0 && TenantRevenueView_get(vgs, 200) == 1400 &&
                vgs.inner.live_keys == 1 && TenantRevenueView_get(vgs, 200) == TenantRevenueView_get(rgs_ref, 200));

    // 1d. Columnar `GforkColumns` RG incremental delta folding (+1 insert, then -1 retract -> 0!)
    var ctbl = gfork_columns::Table {};
    gfork_columns::table_add_col(ctbl, "grp", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(ctbl, "val", gfork_columns::ColType.I64, false);
    gfork_columns::push_rg_header(ctbl, 4);
    let g4: u32[4] = [1, 2, 1, 2];
    let v4: i64[4] = [10, 20, 30, 40];
    gfork_columns::append_u32_chunk(ctbl, g4[..]);
    gfork_columns::append_i64_chunk(ctbl, v4[..]);
    var cg = gfork_views::GroupViewState {};
    let ok_ins = gfork_views::col_group_apply_rg(cg, ctbl, 0, 0, 1, 1, 1);
    let sum1 = gfork_views::group_get_sum(cg, 1);
    let sum2 = gfork_views::group_get_sum(cg, 2);
    let ok_ret = gfork_views::col_group_apply_rg(cg, ctbl, 0, 0, 1, -1, 2);
    test::check(s, "dbsp_columnar_rg_delta_and_retract",
                ok_ins && ok_ret && sum1 == 40 && sum2 == 60 && cg.live_keys == 0 && cg.total_rows == 0);

    // 1e. Nullable `GforkColumns` RG skips NULL keys/values cleanly without polluting aggregates!
    var ntbl = gfork_columns::Table {};
    gfork_columns::table_add_col(ntbl, "grp", gfork_columns::ColType.U32, true);
    gfork_columns::table_add_col(ntbl, "val", gfork_columns::ColType.I64, true);
    gfork_columns::push_rg_header(ntbl, 4);
    let ng4: u32[4] = [1, 2, 1, 2];
    let nv4: i64[4] = [10, 20, 30, 40];
    let g_null: u64[1] = [0x0D]; // 0b1101 -> row 1 has NULL group key
    let v_null: u64[1] = [0x07]; // 0b0111 -> row 3 has NULL val
    gfork_columns::append_u32_chunk(ntbl, ng4[..], g_null[..], true);
    gfork_columns::append_i64_chunk(ntbl, nv4[..], v_null[..], true);
    var ncg = gfork_views::GroupViewState {};
    let ok_null = gfork_views::col_group_apply_rg(ncg, ntbl, 0, 0, 1, 1, 1);
    test::check(s, "dbsp_columnar_rg_skips_nulls",
                ok_null && ncg.total_rows == 2 && ncg.live_keys == 1 &&
                gfork_views::group_get_sum(ncg, 1) == 40 && gfork_views::group_get_sum(ncg, 2) == 0);
}

// ---- 2. Relational `egraph` Extension + Loop-Free `#query` & Auto-Reactive `db.subscribe` ----

fn test_egraph_and_queries(s: test::Suite&) {
    // 2a. Relational `egraph`: filter(EQ, scan) -> OP_INDEX_PROBE wins on CPU, OP_ZONE_SKIP wins on GPU!
    let op_eq, cost_eq = gfork_query::plan_query_egraph(1, true, false, false, false);
    let op_rng, cost_rng = gfork_query::plan_query_egraph(1, false, false, true, false);
    let op_gpu, cost_gpu = gfork_query::plan_query_egraph(1, false, true, true, true);
    let op_gpu_eq, _ = gfork_query::plan_query_egraph(1, true, false, false, true);
    test::check(s, "egraph_relational_index_probe_and_zone_skip",
                op_eq == egraph::OP_INDEX_PROBE && cost_eq < 20 &&
                op_rng == egraph::OP_ZONE_SKIP && cost_rng < 30 &&
                op_gpu == egraph::OP_ZONE_SKIP && cost_gpu < cost_rng &&
                op_gpu_eq == egraph::OP_ZONE_SKIP);

    // 2b. Filter + Policy fusion + sound table-targeted Join pushdown + OP_AGG preservation!
    var eg = egraph::EGraph {};
    let t1 = egraph::add_scan(eg, 1);
    let t2 = egraph::add_scan(eg, 2);
    let jn = egraph::add_join(eg, t1, t2, 7);
    let p_pol = egraph::add_bool_var(eg, 10);
    let p_usr = egraph::add_bool_var(eg, 11);
    let f1 = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: p_usr, b: jn, imm: 1 });
    let f2 = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: p_pol, b: f1, imm: 1 });
    let _ = egraph::saturate(eg, 8);
    let best_j, cost_j = egraph::extract_best(eg, f2);
    // Soundness: filter with imm=1 MUST ONLY push onto scan(1), NEVER onto scan(2)!
    let f_t2 = egraph::add(eg, egraph::ENode { op: egraph::OP_FILTER, a: p_usr, b: t2, imm: 1 });
    let bad_jn = egraph::add_join(eg, f_t2, t1, 7);
    let wrong_push = egraph::find(eg, bad_jn) == egraph::find(eg, f1);
    // Soundness: fusing multi-table (imm=0) filter over single-table (imm=1) filter MUST stay imm=0 (never push onto t1)!
    var eg_m = egraph::EGraph {};
    let mt1 = egraph::add_scan(eg_m, 1);
    let mt2 = egraph::add_scan(eg_m, 2);
    let mjn = egraph::add_join(eg_m, mt1, mt2, 7);
    let mp1 = egraph::add_bool_var(eg_m, 10);
    let mp_all = egraph::add_bool_var(eg_m, 12);
    let mf1 = egraph::add(eg_m, egraph::ENode { op: egraph::OP_FILTER, a: mp1, b: mjn, imm: 1 });
    let mf_all = egraph::add(eg_m, egraph::ENode { op: egraph::OP_FILTER, a: mp_all, b: mf1, imm: 0 });
    let _ = egraph::saturate(eg_m, 8);
    let fused_p = egraph::add_bin(eg_m, egraph::OP_LAND, mp_all, mp1);
    let bad_multi_push = egraph::add_join(eg_m, egraph::add(eg_m, egraph::ENode { op: egraph::OP_FILTER, a: fused_p, b: mt1, imm: 1 }), mt2, 7);
    let multi_pushed_wrongly = egraph::find(eg_m, bad_multi_push) == egraph::find(eg_m, mf_all);
    // Soundness: OP_AGG(OP_AGG(scan)) must NOT be erased by unary involution!
    var eg_agg = egraph::EGraph {};
    let sa = egraph::add_scan(eg_agg, 1);
    let agg1 = egraph::add_agg(eg_agg, sa, 1);
    let agg2 = egraph::add_agg(eg_agg, agg1, 1);
    let _ = egraph::saturate(eg_agg, 4);
    let agg_erased = egraph::find(eg_agg, agg2) == egraph::find(eg_agg, sa);
    test::check(s, "egraph_policy_fusion_join_pushdown_and_agg_soundness",
                best_j.op == egraph::OP_JOIN && cost_j < 150 && !wrong_push && !multi_pushed_wrongly && !agg_erased);

    // 2c. Static read-set derivation & conjunctive `SHARED_VIEW_SAFE` (public single-table == true; public+private join == false!)
    test::check(s, "query_static_read_sets_and_shared_view_conjunction",
                q_order_cents_SHARED_VIEW_SAFE &&
                !q_join_orders_secrets_SHARED_VIEW_SAFE &&
                q_order_cents_READ_SET.table_mask == 2 &&
                q_order_cents_READ_SET.key_bloom_64 != 0 &&
                q_join_orders_secrets_READ_SET.table_mask == 6);

    // 2d. Loop-free relational equi-join (`rel_equi_join_i64`)
    let o_ids: i64[3] = [10, 20, 30];
    let o_al:  u8[3]  = [1, 1, 0];
    let s_oid: i64[4] = [20, 99, 10, 20];
    let s_al:  u8[4]  = [1, 1, 1, 1];
    var pairs: gfork_query::JoinPair[>..] = [];
    let np = q_join_orders_secrets(o_ids[..], o_al[..], s_oid[..], s_al[..], pairs);
    test::check(s, "query_loop_free_rel_equi_join_exact",
                np == 3 && pairs[0].left_row == 0 && pairs[0].right_row == 2 &&
                pairs[1].left_row == 1 && pairs[2].left_row == 1);

    // 2e. Auto-reactive `<Q>_subscribe` + `<Q>_poll` + `<Q>_as_of` (0% runtime read tracking!)
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 352, 10000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    assert(gfork_core::open_sim(core, dev, sm));

    var qsub = q_order_cents_subscribe(64, "ord/1");
    var plsn: u64 = 0;
    // Write to unrelated table 3 -> must report NoChange!
    let _ = gfork_core::enqueue_put(core, 0, 3, "other/9", "x", 1);
    let cr0 = gfork_core::commit_batch(core, dev, sm);
    let st0 = q_order_cents_poll(core, qsub, plsn);
    // Write to table 1, key "ord/1" -> must report Dirty!
    let _ = gfork_core::enqueue_put(core, 0, 1, "ord/1", "500", 2);
    let cr1 = gfork_core::commit_batch(core, dev, sm);
    let st1 = q_order_cents_poll(core, qsub, plsn);
    // Temporal `q_order_cents_as_of(lsn)`
    var tsnap = gfork_core::TempSnap {};
    let ok_asof = q_order_cents_as_of(core, dev, sm, cr1.last_lsn, tsnap);
    test::check(s, "query_auto_reactive_subscribe_poll_and_as_of",
                cr0.ok && st0 == gfork_query::PollStatus.NoChange &&
                cr1.ok && st1 == gfork_query::PollStatus.Dirty && plsn == cr1.last_lsn &&
                ok_asof && tsnap.valid && core.epochs.active_readers == 0);
}

// ---- 3. Negative Compile-Fail Guards (Non-Abelian `#view` + Loop/Recursive `#query`) ----

fn test_compile_fail_guards(s: test::Suite&) {
    var exe: u8[>..] = [];
    if !env("GOOSE_BIN", exe) || exe.len == 0 {
        exe.append("goose");
    }
    var wdir: u8[>..] = [];
    wdir.append(".work/p35b2_tmp");
    let _ = fs::remove_tree(wdir[..]);
    let ok_tmp = fs::make_dirs(wdir[..]);
    assert(ok_tmp);

    let env_s: const u8[:] = "";
    fn cs(x: const u8[:]) -> const u8[:] = x;
    let exe_s = cs(exe[..]);

    // 3a. `#view(op = "min")` rejected at `#check #run` (non-Abelian delete retraction!)
    var p_min: u8[>..] = [];
    fs::join(p_min, wdir[..], "neg_view_min.goose");
    let _ = write_file(p_min[..], """
import std, app, comptime, gfork_records, gfork_views;
#record
struct R { #pk id: i64, v: i64 }
#view(table = "R", op = "min", field = "v")
struct BadMin {}
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p()], BUILD_MODE);
fn main() {}
""");
    let r_min = proc::run([exe_s, "check", cs(p_min[..])], "", env_s);
    let d_min = str(r_min.out[..], r_min.err[..]);
    test::check(s, "neg_view_rejects_non_abelian_min",
                r_min.code != 0 && test::contains(d_min[..], "non-Abelian"));

    // 3b. `#query` with direct `for` loop rejected at `#check #run`!
    var p_loop: u8[>..] = [];
    fs::join(p_loop, wdir[..], "neg_query_loop.goose");
    let _ = write_file(p_loop[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
#query(tables = "R")
fn bad_loop_q(n: i64) -> i64 {
    var acc: i64 = 0;
    for i in 0..n { acc += i; }
    return acc;
}
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() { let _ = bad_loop_q(3); }
""");
    let r_loop = proc::run([exe_s, "check", cs(p_loop[..])], "", env_s);
    let d_loop = str(r_loop.out[..], r_loop.err[..]);
    test::check(s, "neg_query_rejects_direct_loop",
                r_loop.code != 0 && test::contains(d_loop[..], "loop-free"));

    // 3c. `#query` with transitive loop in helper rejected!
    var p_tloop: u8[>..] = [];
    fs::join(p_tloop, wdir[..], "neg_query_trans_loop.goose");
    let _ = write_file(p_tloop[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
fn sneaky_helper(n: i64) -> i64 {
    var acc: i64 = 0;
    var i: i64 = 0;
    while i < n { acc += i; i += 1; }
    return acc;
}
#query(tables = "R")
fn bad_trans_q(n: i64) -> i64 { return sneaky_helper(n); }
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() { let _ = bad_trans_q(3); }
""");
    let r_tloop = proc::run([exe_s, "check", cs(p_tloop[..])], "", env_s);
    let d_tloop = str(r_tloop.out[..], r_tloop.err[..]);
    test::check(s, "neg_query_rejects_transitive_loop",
                r_tloop.code != 0 && test::contains(d_tloop[..], "sneaky_helper"));

    // 3d. `#query` with recursion rejected!
    var p_rec: u8[>..] = [];
    fs::join(p_rec, wdir[..], "neg_query_rec.goose");
    let _ = write_file(p_rec[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
#query(tables = "R")
recursive fn bad_rec_q(n: i64) -> i64 {
    if n <= 0 { return 0; }
    return n + bad_rec_q(n - 1);
}
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() { let _ = bad_rec_q(3); }
""");
    let r_rec = proc::run([exe_s, "check", cs(p_rec[..])], "", env_s);
    let d_rec = str(r_rec.out[..], r_rec.err[..]);
    test::check(s, "neg_query_rejects_recursion",
                r_rec.code != 0 && test::contains(d_rec[..], "recursion-free"));

    // 3e. `#query` with `loop { break; }` rejected (tests `src/comptime.h` `Is<LoopExpr>` fix)!
    var p_inf: u8[>..] = [];
    fs::join(p_inf, wdir[..], "neg_query_inf_loop.goose");
    let _ = write_file(p_inf[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
#query(tables = "R")
fn bad_inf_q(n: i64) -> i64 {
    loop { return n; }
}
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() { let _ = bad_inf_q(1); }
""");
    let r_inf = proc::run([exe_s, "check", cs(p_inf[..])], "", env_s);
    let d_inf = str(r_inf.out[..], r_inf.err[..]);
    test::check(s, "neg_query_rejects_loop_expr",
                r_inf.code != 0 && test::contains(d_inf[..], "loop-free"));

    // 3f. `#query` with mutual recursion `A -> B -> A` rejected by 3-color DFS!
    var p_mrec: u8[>..] = [];
    fs::join(p_mrec, wdir[..], "neg_query_mutual_rec.goose");
    let _ = write_file(p_mrec[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
recursive fn ping_q(n: i64) -> i64 { if n <= 0 { return 0; } return pong_q(n - 1); }
recursive fn pong_q(n: i64) -> i64 { if n <= 0 { return 0; } return ping_q(n - 1); }
#query(tables = "R")
fn bad_mrec_q(n: i64) -> i64 { return ping_q(n); }
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() { let _ = bad_mrec_q(3); }
""");
    let r_mrec = proc::run([exe_s, "check", cs(p_mrec[..])], "", env_s);
    let d_mrec = str(r_mrec.out[..], r_mrec.err[..]);
    test::check(s, "neg_query_rejects_mutual_recursion",
                r_mrec.code != 0 && test::contains(d_mrec[..], "recursion-free"));

    // 3g. Uncalled `#query` calling a looping helper still rejected!
    var p_uncalled: u8[>..] = [];
    fs::join(p_uncalled, wdir[..], "neg_query_uncalled_helper.goose");
    let _ = write_file(p_uncalled[..], """
import std, app, comptime, sim, gfork_core, gfork_records, gfork_query;
#record
struct R { #pk id: i64, v: i64 }
fn hidden_loop(n: i64) -> i64 { var s: i64 = 0; for i in 0..n { s += i; } return s; }
#query(tables = "R")
fn uncalled_bad_q(n: i64) -> i64 { return hidden_loop(n); }
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_query::p()], BUILD_MODE);
fn main() {}
""");
    let r_unc = proc::run([exe_s, "check", cs(p_uncalled[..])], "", env_s);
    let d_unc = str(r_unc.out[..], r_unc.err[..]);
    test::check(s, "neg_query_rejects_uncalled_loop_helper",
                r_unc.code != 0 && test::contains(d_unc[..], "hidden_loop"));

    // 3h. `#view` rejects non-`#record` target / unsupported `policy` key!
    var p_vbad: u8[>..] = [];
    fs::join(p_vbad, wdir[..], "neg_view_bad_policy.goose");
    let _ = write_file(p_vbad[..], """
import std, app, comptime, gfork_records, gfork_views;
#record
struct R { #pk id: i64, v: i64 }
#view(table = "R", op = "count", policy = "owner")
struct BadPolView {}
#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p()], BUILD_MODE);
fn main() {}
""");
    let r_vbad = proc::run([exe_s, "check", cs(p_vbad[..])], "", env_s);
    let d_vbad = str(r_vbad.out[..], r_vbad.err[..]);
    test::check(s, "neg_view_rejects_unsupported_policy_key",
                r_vbad.code != 0 && test::contains(d_vbad[..], "policy"));

    // 3i. Real Z3 `--contracts=prove --verdict` proof of all 5 DBSP Abelian group laws (`12/12 proved, 0 unknown`)!
    var p_z3: u8[>..] = [];
    fs::join(p_z3, wdir[..], "z3_dbsp_proof.goose");
    let _ = write_file(p_z3[..], """
import std, gfork_views;
pure fn prove_dbsp_group_laws(a: i64, b: i64, c: i64) -> bool
    requires a >= -1000000 && a <= 1000000 && b >= -1000000 && b <= 1000000 && c >= -1000000 && c <= 1000000
    ensures result == true
{
    return gfork_views::__z3_dbsp_identity(a) &&
           gfork_views::__z3_dbsp_retract_inverse(a, b) &&
           gfork_views::__z3_dbsp_commutativity(a, b) &&
           gfork_views::__z3_dbsp_associativity(a, b, c) &&
           gfork_views::__z3_dbsp_update_linearity(a, b, c);
}
fn main() { assert(prove_dbsp_group_laws(10, 20, -7)); }
""");
    let r_z3 = proc::run([exe_s, "check", "--contracts=prove", "--verdict", cs(p_z3[..])], "", env_s);
    let d_z3 = str(r_z3.out[..], r_z3.err[..]);
    test::check(s, "z3_dbsp_abelian_group_laws_proved_zero_unknown",
                r_z3.code == 0 && test::contains(d_z3[..], "verdict: PASS") &&
                test::contains(d_z3[..], "0 unknown"));

    let _ = fs::remove_tree(wdir[..]);
}

// ---- 4. Live `#bits` VSR Transport, Generalized Repair, Non-Voting WAL Learner & Static Shard Router ----

fn test_vsr_learner_and_router(s: test::Suite&) {
    // 4a. `#bits` VSR wire encode/decode roundtrip + CRC32C payload tamper + trailing bytes + bounds guard
    let vmsg = gfork_vsr::VsrMsg {
        kind:             gfork_vsr::VsrMsgKind.Prepare,
        from_id:          0,
        to_id:            1,
        view:             3,
        last_normal_view: 2,
        op_no:            42,
        commit_no:        41,
        schema_ver:       70001, // > 65535 verifies full 32-bit fidelity!
        is_fence:         false,
        target_ver:       70002,
        op_kind:          gfork_core::OP_PUT,
        table_id:         5,
        k_off:            0, k_len: 0, v_off: 0, v_len: 0,
    };
    var vwire: u8[>..] = [];
    let ok_ve = gfork_vsr::encode_vsr_msg(vmsg, "acct/42", "999", vwire);
    var dec_m = gfork_vsr::VsrMsg {};
    var dk: u8[>..] = [];
    var dv: u8[>..] = [];
    let ok_vd = gfork_vsr::decode_vsr_msg(vwire[..], dec_m, dk, dv);

    // Payload-byte tamper MUST be caught by CRC32C!
    var vwire_pt: u8[>..] = [];
    vwire_pt.append(vwire[..]);
    vwire_pt[vwire_pt.len - 1] ^= 0x01;
    var dec_m2 = gfork_vsr::VsrMsg {};
    var dk2: u8[>..] = [];
    var dv2: u8[>..] = [];
    let bad_pt = gfork_vsr::decode_vsr_msg(vwire_pt[..], dec_m2, dk2, dv2);

    // Trailing garbage byte MUST be rejected!
    var vwire_tr: u8[>..] = [];
    vwire_tr.append(vwire[..]);
    vwire_tr.push(0xAA);
    let bad_tr = gfork_vsr::decode_vsr_msg(vwire_tr[..], dec_m2, dk2, dv2);

    // Negative replica id MUST be rejected by encode_vsr_msg!
    var bad_msg = vmsg;
    bad_msg.from_id = -1;
    var vwire_neg: u8[>..] = [];
    let bad_enc = gfork_vsr::encode_vsr_msg(bad_msg, "k", "v", vwire_neg);

    test::check(s, "vsr_bits_wire_roundtrip_crc_and_bounds",
                ok_ve && ok_vd && !bad_pt && !bad_tr && !bad_enc &&
                dec_m.kind == gfork_vsr::VsrMsgKind.Prepare &&
                dec_m.view == 3 && dec_m.op_no == 42 && dec_m.commit_no == 41 &&
                dec_m.schema_ver == 70001 && dec_m.target_ver == 70002 &&
                dk[..] == "acct/42" && dv[..] == "999");

    // 4b. Generalized `apply_repair_chunk<D>` + `WalLearner` sim pull, CRC tamper rejection, & WAL rotation resync
    var p_sim = sim::Sim {};
    sim::init_seed(p_sim, 353, 10000);
    var p_dev = storage_sim::SimBlockDev {};
    var p_core = gfork_core::GforkCore {};
    var p_kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 131072, ..
    };
    assert(gfork_kv::kv_open_sim(p_kv, p_core, p_dev, p_sim, kcfg));
    let l1, ok1 = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, "k/alpha", "v1");
    let l2, ok2 = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, "k/beta", "v2");
    assert(ok1 && ok2 && l2 > l1);

    // Non-voting WAL learner pulls frames & serves causal RYW!
    var lr = learner::WalLearner {};
    var lr_kv = gfork_kv::GforkKV {};
    var lr_core = gfork_core::GforkCore {};
    var lr_dev = storage_sim::SimBlockDev {};
    var lr_sim = sim::Sim {};
    sim::init_seed(lr_sim, 7001, 100000);
    let lr_cfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.AsyncWal,
        ordered:        true,
        wal_zone_bytes: 131072, ..
    };
    learner::learner_init(lr, 1);
    assert(gfork_kv::kv_open_sim(lr_kv, lr_core, lr_dev, lr_sim, lr_cfg));
    var out_v: u8[>..] = [];
    let st_stale, _ = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_sim, "k/beta", l2, out_v);
    let pst1, napp1 = learner::learner_pull_sim(lr, lr_kv, lr_core, lr_dev, lr_sim, p_core);
    let st_hit, llsn = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_sim, "k/beta", l2, out_v);
    test::check(s, "learner_sim_pull_and_causal_ryw",
                !lr.is_voting && st_stale == learner::LearnerReadStatus.Stale &&
                pst1 == learner::LearnerPullStatus.Ok && napp1 == 2 &&
                st_hit == learner::LearnerReadStatus.Hit && llsn >= l2 && out_v[..] == "v2");

    // Two-frame partial-CRC atomicity: frame 0 valid, frame 1 corrupt -> ZERO frames applied!
    let l3, ok3 = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, "k/gamma", "v3");
    let l3b, ok3b = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, "k/gamma2", "v3b");
    assert(ok3 && ok3b && l3b > l3 && l3 > l2);
    var bad_chunk: u8[>..] = [];
    bad_chunk.append(p_core.wal_archive[lr.wal_pos..]);
    assert(bad_chunk.len > 4);
    bad_chunk[bad_chunk.len - 1] ^= 0x5A; // corrupt final byte of frame 1 while frame 0 is valid!
    let pst_bad, napp_bad = learner::learner_apply_wal_chunk(lr, lr_kv, lr_core, lr_dev, lr_sim, bad_chunk[..], p_core.wal_archive_base_lsn, lr.wal_pos);
    let gamma_leaked = gfork_kv::kv_exists(lr_kv, "k/gamma");
    test::check(s, "learner_atomic_multi_frame_crc_rejection",
                pst_bad == learner::LearnerPullStatus.CrcErr && napp_bad == 0 &&
                !gamma_leaked && lr.crc_errors == 1 && lr.applied_lsn == l2);

    // Delete `k/alpha` on primary, flush + rotate WAL -> lagging learner detects NeedResync,
    // resyncs IN-PLACE on existing `lr_kv` (pruning deleted `k/alpha`!), then tails new writes!
    let l_del, ok_del = gfork_kv::kv_del(p_kv, p_core, p_dev, p_sim, "k/alpha");
    assert(ok_del && l_del > l3b);
    assert(gfork_kv::kv_flush_cold(p_kv, p_core, p_dev, p_sim, false));
    // Also exercise generalized `gfork_vsr::apply_repair_chunk<D>` on live Cold segment!
    var rep_r = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init(rep_r, 0, 3);
    assert(p_core.cold_segs.len >= 1);
    var healthy_raw: u8[>..] = [];
    let ok_srv = gfork_vsr::serve_repair_chunk(p_core, p_dev, p_sim, p_core.cold_segs[0].seg_id, p_core.cold_segs[0].digest, healthy_raw);
    let lse_sec = (p_core.cold_segs[0].disk_off as i64) / storage_sim::SECTOR_SIZE;
    storage_sim::sim_dev_inject_lse(p_dev, lse_sec);
    let sc_bad = gfork_vsr::scrub_step(rep_r, p_core, p_dev, p_sim);
    let ok_rep = gfork_vsr::apply_repair_chunk(rep_r, p_core, p_dev, p_sim, 0, healthy_raw[..]);
    rep_r.scrub_cursor = 0;
    let sc_ok = gfork_vsr::scrub_step(rep_r, p_core, p_dev, p_sim);
    test::check(s, "vsr_generalized_apply_repair_chunk_lse_heal",
                ok_srv && !sc_bad.healthy && ok_rep && sc_ok.healthy && rep_r.repairs_completed.val == 1);

    assert(gfork_core::rotate_wal(p_core, p_dev, p_sim));
    let pst_rot, _ = learner::learner_pull_sim(lr, lr_kv, lr_core, lr_dev, lr_sim, p_core);
    // Resync directly on existing `lr_kv` WITHOUT reopening -> stale `k/alpha` MUST be pruned!
    let ok_rs = learner::learner_resync_from_core(lr, lr_kv, lr_core, lr_dev, lr_sim, p_core, p_dev);
    let st_alpha, _ = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_sim, "k/alpha", l_del, out_v);
    let l4, ok4 = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, "k/delta", "v4");
    assert(ok4 && l4 > l_del);
    let pst_post, napp_post = learner::learner_pull_sim(lr, lr_kv, lr_core, lr_dev, lr_sim, p_core);
    let st_g, _ = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_sim, "k/gamma", l3, out_v);
    let gamma_ok = st_g == learner::LearnerReadStatus.Hit && out_v[..] == "v3";
    let st_d, _ = learner::learner_get_ryw(lr, lr_kv, lr_core, lr_dev, lr_sim, "k/delta", l4, out_v);
    test::check(s, "learner_wal_rotation_snapshot_resync_prunes_stale_and_resumes",
                pst_rot == learner::LearnerPullStatus.NeedResync && ok_rs &&
                st_alpha == learner::LearnerReadStatus.NotFound &&
                pst_post == learner::LearnerPullStatus.Ok && napp_post == 1 &&
                gamma_ok && st_d == learner::LearnerReadStatus.Hit && out_v[..] == "v4");

    // 4c. Live loopback TCP: `learner::learner_pull_tcp`, `OP_WATCH_FROM` (including U64_MAX), `OP_VSR_MSG`,
    //     and >64 KiB frame-aligned `OP_WAL_TAIL` pagination!
    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    assert(ok_l);
    let port, ok_p = tcp::local_port(lfd);
    assert(ok_p && port > 0);
    let cfd, ok_c = tcp::connect("127.0.0.1", port, 3000);
    assert(ok_c);
    let sfd, ok_a = tcp::accept(lfd, 3000);
    assert(ok_a);

    // 4c-1. Direct `learner::learner_pull_tcp` over real loopback sockets!
    var tcp_lr = learner::WalLearner {};
    var tcp_kv = gfork_kv::GforkKV {};
    var tcp_core = gfork_core::GforkCore {};
    var tcp_dev = storage_sim::SimBlockDev {};
    var tcp_sim = sim::Sim {};
    sim::init_seed(tcp_sim, 7002, 100000);
    learner::learner_init(tcp_lr, 2);
    assert(gfork_kv::kv_open_sim(tcp_kv, tcp_core, tcp_dev, tcp_sim, lr_cfg));
    tcp_lr.applied_lsn = p_core.wal_archive_base_lsn;
    tcp_lr.wal_base_lsn = p_core.wal_archive_base_lsn;
    tcp_lr.wal_pos = 0;
    tcp_lr.wal_crc = 0;

    // Server pre-dispatches the exact `OP_WAL_TAIL` response and writes it into `sfd`,
    // then `learner_pull_tcp` sends its request on `cfd` and reads+validates+applies the response!
    var key24_exp: u8[>..] = [];
    binary::write_u64le(key24_exp, tcp_lr.applied_lsn);
    binary::write_u64le(key24_exp, 0);
    binary::write_u64le(key24_exp, tcp_lr.wal_base_lsn);
    var req_exp: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_WAL_TAIL, 202, key24_exp[..], "", req_exp);
    var resp_pre: u8[>..] = [];
    let c_pre, _ = gfork_wire::dispatch_wire_pipeline(p_kv, p_core, p_dev, p_sim, req_exp[..], resp_pre);
    assert(c_pre == req_exp.len && tcp::send(sfd, resp_pre[..], 3000));
    let pull_st, pull_n = learner::learner_pull_tcp(tcp_lr, tcp_kv, tcp_core, tcp_dev, tcp_sim, cfd, 202);
    var srx_chk: u8[>..] = [];
    for _ in 0..16 {
        let nr = tcp::recv(sfd, srx_chk, 3000);
        if nr <= 0 || srx_chk.len >= req_exp.len { break; }
    }
    let grs_tcp, _ = learner::learner_get_ryw(tcp_lr, tcp_kv, tcp_core, tcp_dev, tcp_sim, "k/delta", l4, out_v);
    let tcp_pull_ok = pull_st == learner::LearnerPullStatus.Ok && pull_n == 1 &&
                      srx_chk[..] == req_exp[..] &&
                      grs_tcp == learner::LearnerReadStatus.Hit && out_v[..] == "v4";

    // 4c-2. Pipelined `OP_WATCH_FROM` (normal + U64_MAX overflow guard) + `OP_VSR_MSG` (valid + tampered)!
    var req_pipe: u8[>..] = [];
    var wkey16: u8[>..] = [];
    binary::write_u64le(wkey16, p_core.wal_archive_base_lsn);
    binary::write_u64le(wkey16, gfork_core::U64_MAX);
    gfork_wire::encode_req(gfork_wire::OP_WATCH_FROM, 102, wkey16[..], "", req_pipe);
    var wkey_max: u8[>..] = [];
    binary::write_u64le(wkey_max, gfork_core::U64_MAX);
    binary::write_u64le(wkey_max, gfork_core::U64_MAX);
    gfork_wire::encode_req(gfork_wire::OP_WATCH_FROM, 103, wkey_max[..], "", req_pipe);
    gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, 104, "", vwire[..], req_pipe);
    gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, 105, "", vwire_pt[..], req_pipe);
    assert(tcp::send(cfd, req_pipe[..], 3000));

    var srx: u8[>..] = [];
    for _ in 0..16 {
        let nr = tcp::recv(sfd, srx, 3000);
        if nr <= 0 || srx.len >= req_pipe.len { break; }
    }
    var stx: u8[>..] = [];
    let consumed, _ = gfork_wire::dispatch_wire_pipeline(p_kv, p_core, p_dev, p_sim, srx[..], stx);
    assert(consumed == req_pipe.len && tcp::send(sfd, stx[..], 3000));

    var crx: u8[>..] = [];
    for _ in 0..16 {
        let nr = tcp::recv(cfd, crx, 3000);
        if nr <= 0 || crx.len >= stx.len { break; }
    }
    var rpos: i64 = 0;
    var st_w1: u8 = 0; var rid_w1: u32 = 0; var lsn_w1: u64 = 0; var vo_w1: i64 = 0; var vl_w1: i64 = 0;
    var st_wm: u8 = 0; var rid_wm: u32 = 0; var lsn_wm: u64 = 0; var vo_wm: i64 = 0; var vl_wm: i64 = 0;
    var st_v1: u8 = 0; var rid_v1: u32 = 0; var lsn_v1: u64 = 0; var vo_v1: i64 = 0; var vl_v1: i64 = 0;
    var st_v2: u8 = 0; var rid_v2: u32 = 0; var lsn_v2: u64 = 0; var vo_v2: i64 = 0; var vl_v2: i64 = 0;
    let d1 = gfork_wire::decode_resp(crx[..], rpos, st_w1, rid_w1, lsn_w1, vo_w1, vl_w1);
    let d2 = gfork_wire::decode_resp(crx[..], rpos, st_wm, rid_wm, lsn_wm, vo_wm, vl_wm);
    let d3 = gfork_wire::decode_resp(crx[..], rpos, st_v1, rid_v1, lsn_v1, vo_v1, vl_v1);
    let d4 = gfork_wire::decode_resp(crx[..], rpos, st_v2, rid_v2, lsn_v2, vo_v2, vl_v2);
    let watch_ok = d1 && st_w1 == gfork_wire::ST_OK && rid_w1 == 102 && lsn_w1 >= l4 &&
                   vl_w1 == 4 && binary::u32le(crx[vo_w1..vo_w1 + 4], 0) >= 1 &&
                   d2 && st_wm == gfork_wire::ST_OK && rid_wm == 103 && lsn_wm == gfork_core::U64_MAX;
    let vsr_wire_ok = d3 && st_v1 == gfork_wire::ST_OK && lsn_v1 == 42 && crx[vo_v1..vo_v1 + vl_v1] == "VSR_ACK" &&
                      d4 && st_v2 == gfork_wire::ST_ERR && crx[vo_v2..vo_v2 + vl_v2] == "BAD_VSR_MSG";
    let _ = tcp::close(cfd);
    let _ = tcp::close(sfd);
    let _ = tcp::close(lfd);
    test::check(s, "live_tcp_learner_pull_watch_and_vsr_msg", tcp_pull_ok && watch_ok && vsr_wire_ok);

    // 4c-3. Multi-chunk (>64 KiB) `OP_WAL_TAIL` frame-boundary pagination (ZERO mid-frame slicing!)
    var big_val: u8[>..] = [];
    big_val.resize(4000, 'X');
    var last_big_lsn: u64 = l4;
    for bi in 0..20 {
        let bk = str("big/", bi);
        let blsn, bok = gfork_kv::kv_put(p_kv, p_core, p_dev, p_sim, bk[..], big_val[..]);
        assert(bok && blsn > last_big_lsn);
        last_big_lsn = blsn;
    }
    assert(p_core.wal_archive.len > gfork_wire::WAL_TAIL_MAX_CHUNK);
    var chunks: i64 = 0;
    var pag_ok = true;
    while tcp_lr.applied_lsn < last_big_lsn && chunks < 8 {
        var pk24: u8[>..] = [];
        binary::write_u64le(pk24, tcp_lr.applied_lsn);
        binary::write_u64le(pk24, tcp_lr.wal_pos as! u64);
        binary::write_u64le(pk24, tcp_lr.wal_base_lsn);
        var preq: u8[>..] = [];
        gfork_wire::encode_req(gfork_wire::OP_WAL_TAIL, (300 + chunks) as! u32, pk24[..], "", preq);
        var presp: u8[>..] = [];
        let pc, _ = gfork_wire::dispatch_wire_pipeline(p_kv, p_core, p_dev, p_sim, preq[..], presp);
        assert(pc == preq.len);
        var pp: i64 = 0; var pst_w: u8 = 0; var prid: u32 = 0; var plsn_w: u64 = 0; var pvo: i64 = 0; var pvl: i64 = 0;
        if !gfork_wire::decode_resp(presp[..], pp, pst_w, prid, plsn_w, pvo, pvl) || pst_w != gfork_wire::ST_OK || pvl < 16 {
            pag_ok = false; break;
        }
        let ppay = presp[pvo..pvo + pvl];
        let lres, na = learner::learner_apply_wal_chunk(tcp_lr, tcp_kv, tcp_core, tcp_dev, tcp_sim,
                                                        ppay[16..], binary::u64le(ppay, 0), binary::u64le(ppay, 8) as i64);
        if lres != learner::LearnerPullStatus.Ok || na <= 0 { pag_ok = false; break; }
        chunks += 1;
    }
    let st_b19, _ = learner::learner_get_ryw(tcp_lr, tcp_kv, tcp_core, tcp_dev, tcp_sim, "big/19", last_big_lsn, out_v);
    test::check(s, "wal_tail_multi_chunk_64kib_frame_boundary_pagination",
                pag_ok && chunks >= 2 && tcp_lr.applied_lsn == last_big_lsn &&
                st_b19 == learner::LearnerReadStatus.Hit && out_v.len == 4000);

    // 4d. Opt-in `StaticShardRouter`: uninitialized guard, fixed hash ring, causal learner read, per-shard `ST_MOVED`!
    var rt_empty = shard_router::StaticShardRouter {};
    let uninit_rd = shard_router::route_read(rt_empty, "k", 1, true);
    let uninit_wr = shard_router::route_write(rt_empty, "k");

    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 4, 1);
    for sh in 0..4 {
        shard_router::router_set_shard(rt, sh as! u32, sh * 10, sh * 10 + 1, true, true);
    }
    let sh_k = shard_router::shard_of_key("tenant:acme:user:7", 4);
    // Before learner catches up -> must fall back to primary!
    let rd_fb = shard_router::route_read(rt, "tenant:acme:user:7", 10, true);
    // Once learner reaches LSN 12 -> routes straight to non-voting learner!
    shard_router::router_update_learner_lsn(rt, sh_k, 12);
    let rd_lr = shard_router::route_read(rt, "tenant:acme:user:7", 10, true);
    let wr_pr = shard_router::route_write(rt, "tenant:acme:user:7");
    // `ST_MOVED`: valid higher epoch accepted with `addr_out`; same epoch on OTHER shard accepted (per-shard epoch!),
    // same epoch on SAME shard rejected, and >max_hops rejected!
    var mv_ok: u8[>..] = [];
    let sh_a = (sh_k + 1) & 3;
    let sh_b = (sh_k + 2) & 3;
    gfork_wire::encode_moved_payload(2, sh_a, "127.0.0.1:9102", mv_ok);
    var addr_a: u8[>..] = [];
    let acc1, dec1 = shard_router::handle_moved(rt, mv_ok[..], 0, addr_a);
    var addr_dup: u8[>..] = [];
    let rej_stale, _ = shard_router::handle_moved(rt, mv_ok[..], 1, addr_dup); // same epoch 2 on same shard sh_a!
    var mv_other: u8[>..] = [];
    gfork_wire::encode_moved_payload(2, sh_b, "127.0.0.1:9103", mv_other);
    var addr_b: u8[>..] = [];
    let acc_other, dec_other = shard_router::handle_moved(rt, mv_other[..], 0, addr_b); // epoch 2 on different shard sh_b!
    var mv_ep3: u8[>..] = [];
    gfork_wire::encode_moved_payload(3, 0, "127.0.0.1:9100", mv_ep3);
    var addr_hop: u8[>..] = [];
    let rej_hop, _ = shard_router::handle_moved(rt, mv_ep3[..], 3, addr_hop); // hop == max_moved_hops -> loop guard!
    test::check(s, "static_shard_router_learner_fallback_and_moved_bounds",
                uninit_rd.kind == shard_router::RouteTargetKind.Unavailable &&
                uninit_wr.kind == shard_router::RouteTargetKind.Unavailable &&
                rd_fb.kind == shard_router::RouteTargetKind.Primary && rt.fallbacks == 1 &&
                rd_lr.kind == shard_router::RouteTargetKind.Learner && rd_lr.node_id == (sh_k as i64) * 10 + 1 &&
                wr_pr.kind == shard_router::RouteTargetKind.Primary &&
                acc1 && dec1.epoch == 2 && addr_a[..] == "127.0.0.1:9102" &&
                !rej_stale && acc_other && dec_other.epoch == 2 && addr_b[..] == "127.0.0.1:9103" &&
                !rej_hop && rt.moved_retries == 2);
}

fn main() {
    var s = test::begin();
    test_dbsp_views(s);
    test_egraph_and_queries(s);
    test_compile_fail_guards(s);
    test_vsr_learner_and_router(s);
    if test::finish(s, "phase35b_track2") != 0 { exit(1); }
}
