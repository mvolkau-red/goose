// Phase 43 / Stage 43D Comprehensive Verification Suite (`test/phase43d_verify.goose`).
// Covers:
//   1. `43D-0`: `CP-121` (`gfork_core` single-probe & `SingleReadSpan`), `CP-122b` (`#cold` omitted
//      from `<R>HotRow` + `<R>ColdRow` + `DT_FIELD_ACCESS` `"HotRow"` fix), `CP-123a/b` (pure AVX2
//      `gt_f32_mask8_par` + `<const W>` `interleave_coros`), `CP-210a/b/c` (5B SIMD SwissTable
//      `gfork_kv`, CL0 `ChunkMeta` + AMAC `par_hash_join_i64`, `gfork_ledger` H2 + 64B `AccountHot`),
//      `CP-127` (`staged_tx` guard, true 1x `gfork_vsr` Prepare + 69B Commit watermark + crash recovery,
//      `AtomicSnap` in `shard_router`/`pattern_rag`).
//   2. `43D-1` (Pulled `50B` Core): `ilp::interleave_coro_fn<8>` native stackless `coro fn` AMAC
//      driver & zero-`trusted` slice-bound witnesses (`ValidUtf8Slice`, `AsciiSlice`,
//      `json::decode_utf8_slice`, `SortedI64Slice`, `NoNullNoNanF64Slice`).
//   3. `43D-2`: `gfork_wire` `rfl & 1` LZ4 roundtrip + fail-closed + `DbrRope`; `learner` cross-AZ
//      LZ4/Zstd `OP_WAL_PUSH` + auto-bail; `s3_dr` Zstd-before-AEAD + `CompactMmr` + FastCDC
//      shifted-insert dedup (`>= 3x` fewer chunks) + `lazy_get_shared`; `sse` Zstd-Dict + 0-byte dedup.
//   4. `43D-3`: `GforkColumns` `bitunpack_u32_bw<const BW>` + fused FOR, FSST (`>= 2x` + compressed
//      eq/prefix predicates), ALP (bit-exact lossless incl. `-0.0`/NaN/Inf + `>= 2x`), Exact `U128`
//      `PgmIndex128` (incl. keys > 2^53 + duplicates + `f64`), Phase-44 callback hooks, per-RG
//      `rg_digest` + `RgCompactMmr` RFC-6962 parity with `merkle_log::CompactMmr`, & unified `egraph`
//      relational + DBSP optimizer (`OP_PROJECT`, `OP_DELTA`, self-join elim, `gfork_views::plan_view_egraph`).
import std, test, app, comptime, binary, bits, vsimd, ilp, http, json, sse, egraph, sim, storage_sim, time, trace_ir;
import gfork_core, gfork_kv, gfork_records, gfork_columns, gfork_query, gfork_views, zstd;
import gfork_ledger.gfork_ledger;
import gfork_cluster.gfork_vsr, gfork_cluster.gfork_wire, gfork_cluster.learner, gfork_cluster.s3_dr;
import gfork_cluster.merkle_log, gfork_cluster.shard_router;
import gfork_evolve.pattern_rag, gfork_search.gfork_search;

#record
struct ColdSplitOrder {
    #pk id:       i64,
    amount:       i64,
    #cold notes:  const u8[:],
    #cold audit:  i64,
}

#view(table = "ColdSplitOrder", op = "sum", field = "amount", filter = "amount > 0")
struct ColdSplitOrderSum {}

#query(tables = "ColdSplitOrder", fields = "id, amount", key_eq = "ord1")
fn q_cold_order_amt(t: const ColdSplitOrderTable&, row: i64) -> i64 {
    return t.hot[row].amount;
}

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p(), gfork_query::p()], BUILD_MODE);

// ---- Helper structs & native `coro fn` for `43D-1` ----
struct JsonPayload {
    score: i64     = 0,
    ok:    bool    = false,
    user:  u8[>..] = [],
}

coro fn sync_immediate_coro(v: i64) -> i64 {
    if v < 0 { yield 0; }
    return v * 2 + 1;
}

coro fn chase4_coro(arr: const i32[:], mask: i64, start: i64) -> i64 {
    var idx = start & mask;
    prefetch_read(arr[idx], 0);
    yield 0;
    idx = arr[idx] & mask;
    prefetch_read(arr[idx], 0);
    yield 0;
    idx = arr[idx] & mask;
    prefetch_read(arr[idx], 0);
    yield 0;
    idx = arr[idx] & mask;
    prefetch_read(arr[idx], 0);
    yield 0;
    idx = arr[idx] & mask;
    prefetch_read(arr[idx], 0);
    yield 0;
    return arr[idx];
}

// ---- Test 1: `CP-121` (`gfork_core` single-probe, `key_hash64`, `SingleReadSpan` manifest) ----
fn test_1_cp121_gfork_core_single_probe_and_manifest(s: test::Suite&) {
    let h1 = gfork_core::key_hash64(1, "tenant/a/key1");
    let h2 = gfork_core::key_hash64(2, "tenant/a/key1");
    let h3 = gfork_core::key_hash64(1, "tenant/a/key2");
    let h_ok = h1 != 0 && h2 != 0 && h3 != 0 && h1 != h2 && h1 != h3;

    var sm = sim::Sim { .. };
    sim::init_seed(sm, 4301, 20000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    assert(gfork_core::open_sim(core, dev, sm));

    fn count_active(c: const gfork_core::GforkCore&) -> i64 {
        var n: i64 = 0;
        for r in c.hot_nodes { if r.active && !r.deleted { n += 1; } }
        return n;
    }
    let _ = gfork_core::enqueue_put(core, 0, 1, "k1", "v1", 10);
    let _ = gfork_core::enqueue_put(core, 0, 1, "k2", "v2", 11);
    let _ = gfork_core::commit_batch(core, dev, sm);
    let c1 = count_active(core);
    // Overwrite existing key: active count MUST stay 2 (single-probe `was_active == true`).
    let _ = gfork_core::enqueue_put(core, 0, 1, "k1", "v1_new", 12);
    let _ = gfork_core::commit_batch(core, dev, sm);
    let c2 = count_active(core);
    // Delete existing key: active count drops to 1; deleting missing key keeps 1.
    let _ = gfork_core::enqueue_del(core, 0, 1, "k1", 13);
    let _ = gfork_core::enqueue_del(core, 0, 1, "missing", 14);
    let _ = gfork_core::commit_batch(core, dev, sm);
    let c3 = count_active(core);
    // Re-insert previously deleted key: active count rises back to 2!
    let _ = gfork_core::enqueue_put(core, 0, 1, "k1", "v1_revived", 15);
    let _ = gfork_core::commit_batch(core, dev, sm);
    let c4 = count_active(core);

    // `SingleReadSpan<8>` / `<72>` indirect manifest encode + decode + truncated fail-closed!
    var enc: u8[>..] = [];
    var dig_man: u8[32] = [0; 32];
    var segs_in: gfork_core::ColdSegDesc[>..] = [];
    var d0: u8[32] = [0; 32]; d0[0] = 0xAA; d0[31] = 0x55;
    segs_in.push(gfork_core::ColdSegDesc {
        seg_id: 7, min_lsn: 10, max_lsn: 20, disk_off: 4096, disk_len: 16384, rec_count: 12,
        digest: d0,
    });
    gfork_core::encode_indirect_manifest(segs_in[..], enc, dig_man);
    var segs_out: gfork_core::ColdSegDesc[>..] = [];
    var segs_trunc: gfork_core::ColdSegDesc[>..] = [];
    let ok_dec = gfork_core::decode_indirect_manifest(enc[..], dig_man, segs_out);
    let ok_trunc = !gfork_core::decode_indirect_manifest(enc[..enc.len - 5], dig_man, segs_trunc);
    let man_ok = ok_dec && segs_out.len == 1 && segs_out[0].seg_id == 7 &&
                 segs_out[0].digest[0] == 0xAA && segs_out[0].digest[31] == 0x55 && ok_trunc &&
                 core.hot_active_count == 3; // k1 + k2 + missing tombstone = 3 active slots, overwrite did not double-count!

    test::check(s, "cp121_gfork_core_single_probe_hash_and_single_read_manifest",
                h_ok && c1 == 2 && c2 == 2 && c3 == 1 && c4 == 2 && man_ok);
}

// ---- Test 2: `CP-122b` (`#cold` omitted from `<R>HotRow` + `<R>ColdRow` + `DT_FIELD_ACCESS`) ----
fn test_2_cp122b_records_cold_split_and_dt_field_access(s: test::Suite&) {
    var tbl = ColdSplitOrderTable {};
    let r0 = ColdSplitOrder_insert(tbl, 101, 500, "cold note alpha", 9001);
    let r1 = ColdSplitOrder_insert(tbl, 102, 750, "cold note beta", 9002);
    let amt0 = q_cold_order_amt(tbl, r0);
    let n0 = ColdSplitOrder_view_notes(tbl, r0);
    let a1 = tbl.cold[r1].audit;

    let ok_upd = ColdSplitOrder_update(tbl, 101, 600, "updated cold note", 9999);
    let n0_u = ColdSplitOrder_view_notes(tbl, r0);
    let a0_u = tbl.cold[r0].audit;

    // WAL roundtrip preserves both hot and `#cold` fields!
    var wbuf: u8[>..] = [];
    ColdSplitOrder_encode_wal(tbl, r0, wbuf);
    var tbl2 = ColdSplitOrderTable {};
    let nr, ok_w = ColdSplitOrder_decode_wal_apply(tbl2, wbuf[..], true, 101);
    let wal_ok = ok_w && nr == 0 && tbl2.hot[0].amount == 600 &&
                 ColdSplitOrder_view_notes(tbl2, 0) == "updated cold note" &&
                 tbl2.cold[0].audit == 9999;

    // Hot row omits `#cold` fields (`notes`, `audit`); cold row stores them; Stage-2 `DT_FIELD_ACCESS` verifies reads!
    test::check(s, "cp122b_records_cold_split_wal_roundtrip_and_dt_field_access",
                r0 == 0 && r1 == 1 && amt0 == 500 && n0 == "cold note alpha" && a1 == 9002 &&
                ok_upd >= 0 && n0_u == "updated cold note" && a0_u == 9999 &&
                wal_ok && tbl.cold.len == tbl.hot.len && tbl.cold[0].audit == 9999);
}

// ---- Test 3: `CP-123a/b` (pure AVX2 `gt_f32_mask8_par` + `<const W>` `interleave_coros_w`) ----
struct TinyCoro {
    idx:  i64 = 0,
    step: i64 = 0,
    val:  i64 = 0,
}

fn test_3_cp123_pure_avx2_gt_f32_and_const_w_coros(s: test::Suite&) {
    let z32: f32 = 0.0;
    let nan32 = z32 / z32;
    let vals: f32[16] = [
        -5.0, -0.0, 0.0, 0.5, 1.0, 1.5, nan32, 99.0,
        2.0, -1.0, 1.0, 1.0001, 0.9999, nan32, 3.5, 10.0,
    ];
    let m0 = gfork_columns::gt_f32_mask8_par(vals[..], 0, 1.0);
    let m1 = gfork_columns::gt_f32_mask8_par(vals[..], 8, 1.0);
    // Expected bits: [0..7] -> indices 5 (1.5), 7 (99.0) => (1<<5)|(1<<7) = 160
    // Expected bits: [8..15] -> indices 0 (2.0), 3 (1.0001), 6 (3.5), 7 (10.0) => 1|8|64|128 = 201
    let simd_ok = m0 == 160 && m1 == 201;

    var out4: i64[>..] = []; out4.resize(37, 0);
    ilp::interleave_coros_w<4, TinyCoro>(37) { idx, is_init, c, keep_active =>
        if is_init { c.idx = idx; c.step = 0; c.val = idx * 3 + 1; keep_active = true; }
        else {
            c.step += 1;
            c.val += 10;
            if c.step >= 2 { out4[c.idx] = c.val; keep_active = false; }
            else { keep_active = true; }
        }
    };
    var out16: i64[>..] = []; out16.resize(37, 0);
    ilp::interleave_coros_w<16, TinyCoro>(37) { idx, is_init, c, keep_active =>
        if is_init { c.idx = idx; c.step = 0; c.val = idx * 3 + 1; keep_active = true; }
        else {
            c.step += 1;
            c.val += 10;
            if c.step >= 2 { out16[c.idx] = c.val; keep_active = false; }
            else { keep_active = true; }
        }
    };
    var coro_ok = true;
    for i in 0..37 {
        if out4[i] != i * 3 + 21 || out16[i] != i * 3 + 21 { coro_ok = false; break; }
    }
    test::check(s, "cp123_pure_avx2_gt_f32_and_const_w_interleave_coros", simd_ok && coro_ok);
}

// ---- Test 4: `CP-210a/b/c` (5B SIMD SwissTable KV, CL0 ChunkMeta + AMAC join, Ledger H2 + 64B AccountHot) ----
fn test_4_cp210_swisstable_kv_amac_join_and_ledger_h2(s: test::Suite&) {
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 4304, 50000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, sm, gfork_kv::KvConfig { .. }));

    var kv_ok = true;
    for i in 0..500 {
        let k = str("sw/", i);
        let v = str("val_", i * 7);
        let _, okp = gfork_kv::kv_put(kv, core, dev, sm, k[..], v[..]);
        if !okp { kv_ok = false; break; }
    }
    // Overwrite evens, delete multiples of 5, verify 5B SwissTable `kv_get_view` + `kv_put_ttl` 1-batch + `kv_expire_due`!
    for i in 0..500 {
        let k = str("sw/", i);
        if i % 5 == 0 {
            let _, okd = gfork_kv::kv_del(kv, core, dev, sm, k[..]);
            if !okd { kv_ok = false; break; }
        } else if i % 2 == 0 {
            let v = str("upd_", i);
            let _, okp = gfork_kv::kv_put(kv, core, dev, sm, k[..], v[..]);
            if !okp { kv_ok = false; break; }
        }
    }
    for i in 0..500 {
        let k = str("sw/", i);
        let vw, found = gfork_kv::kv_get_view(kv, k[..]);
        if i % 5 == 0 {
            if found { kv_ok = false; break; }
        } else if i % 2 == 0 {
            let exp = str("upd_", i);
            if !found || vw != exp[..] { kv_ok = false; break; }
        } else {
            let exp = str("val_", i * 7);
            if !found || vw != exp[..] { kv_ok = false; break; }
        }
    }
    let _, ok_ttl = gfork_kv::kv_put_ttl(kv, core, dev, sm, "ttl_k", "ephemeral", 100);
    let _, f_before = gfork_kv::kv_get_view(kv, "ttl_k");
    let n_exp = gfork_kv::kv_expire_due(kv, 200);
    let _, f_after = gfork_kv::kv_get_view(kv, "ttl_k");
    kv_ok = kv_ok && ok_ttl && f_before && n_exp == 1 && !f_after && kv.tab_ctrl.len > 16;

    // `CP-210b`: `par_hash_join_i64` 8-lane AMAC + `i32` links parity on multi-match keys!
    var lt = gfork_columns::Table {};
    var rt = gfork_columns::Table {};
    var lk: i64[>..] = [];
    var rk: i64[>..] = [];
    for i in 0..256 { lk.push(i % 32); }
    for i in 0..64 { rk.push(i % 32); } // each key 0..31 appears 2x on right, 8x on left => 512 matches!
    assert(gfork_columns::append_col_i64(lt, "k", lk[..]));
    assert(gfork_columns::append_col_i64(rt, "k", rk[..]));
    let jm = gfork_columns::par_hash_join_i64(lt, 0, rt, 0);
    let join_ok = jm.len == 512;

    // `CP-210c`: `GforkLedger` H2 tags + 64B `AccountHot` sync across create & transfer!
    var lg = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(lg, 64, 128);
    var a1 = gfork_ledger::Account { id: U128 { lo: 1, hi: 0 }, ledger: 1, code: 10 };
    var a2 = gfork_ledger::Account { id: U128 { lo: 2, hi: 0 }, ledger: 1, code: 10 };
    let acs: gfork_ledger::Account[2] = [a1, a2];
    var ares: gfork_ledger::BatchResult[>..] = [];
    let na_ok = gfork_ledger::create_accounts_batch(lg, acs[..], 1000, ares);
    var x1 = gfork_ledger::Transfer {
        id: U128 { lo: 100, hi: 0 },
        debit_account_id: U128 { lo: 1, hi: 0 },
        credit_account_id: U128 { lo: 2, hi: 0 },
        amount: U128 { lo: 250, hi: 0 },
        ledger: 1, code: 10,
    };
    let xfs: gfork_ledger::Transfer[1] = [x1];
    var xres: gfork_ledger::BatchResult[>..] = [];
    let nx_ok = gfork_ledger::create_transfers_batch(lg, xfs[..], 1001, xres);
    let ah_one: gfork_ledger::AccountHot[1] = [gfork_ledger::AccountHot {}];
    let lg_ok = na_ok == 2 && nx_ok == 1 && bytes_of(ah_one[..]).len == 64 &&
                lg.acct_h2.len == lg.acct_ht.len && lg.xfr_h2.len == lg.xfr_ht.len &&
                lg.acct_hot.len == 2 && lg.acct_hot[0].debits_posted.lo == 250 &&
                lg.acct_hot[1].credits_posted.lo == 250;

    test::check(s, "cp210_swisstable_kv_amac_join_and_ledger_h2_hot_split",
                kv_ok && join_ok && lg_ok);
}

// ---- Test 5: `CP-127` (`staged_tx` guard, true 1x `gfork_vsr` Prepare + 69B Commit, `AtomicSnap`) ----
fn test_5_cp127_staged_tx_1x_vsr_wal_and_atomic_snap(s: test::Suite&) {
    // 5a. `gfork_vsr` true 1x payload write on Prepare + 69B `_vsr/meta` Commit watermark + recovery!
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 4306, 50000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    assert(gfork_core::open_sim(core, dev, sm));
    var net = gfork_vsr::VsrNet {};
    var tr = trace_ir::TraceLog {};
    var rep = gfork_vsr::VsrReplica { .. };
    gfork_vsr::replica_init_durable(rep, 0, 3);

    let op1 = gfork_vsr::propose_put_durable(rep, core, dev, net, sm, 1, "vsr/k1", "payload_alpha", tr, time::MonoNs { ns: 1000 });
    let ok_p1 = op1 == 1;
    // Before Commit: entry is durably staged in `_vsr/log/*`, NOT yet visible in table 1!
    let bi_b0 = gfork_core::arena_index_find(core.hot_buckets, core.hot_nodes[..], core.kv_arena[..], 1, "vsr/k1", false);
    let vis_before = bi_b0 >= 0 && core.hot_nodes[bi_b0].active;
    let wal_after_prep = core.bounds.tail;

    // Deliver quorum PrepareOk from backup 1 through real `handle_msg` -> advances `commit_no = 1` and commits!
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    let pok = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.PrepareOk,
        from_id: 1, to_id: 0, view: 0, op_no: op1,
    };
    let _ = gfork_vsr::handle_msg(rep, core, dev, mlog, net, sm, pok, "", "", tr, time::MonoNs { ns: 1001 });
    let n_app = rep.applied_no;
    let bi_a = gfork_core::arena_index_find(core.hot_buckets, core.hot_nodes[..], core.kv_arena[..], 1, "vsr/k1", false);
    let vis_after = bi_a >= 0 && core.hot_nodes[bi_a].active &&
                    core.kv_arena[core.hot_nodes[bi_a].v_off..core.hot_nodes[bi_a].v_off + core.hot_nodes[bi_a].v_len] == "payload_alpha";
    let wal_after_commit = core.bounds.tail;
    // Commit adds ONLY the 69B `_vsr/meta` commit watermark (1 WAL LSN), NOT re-writing the payload!
    let one_x_ok = ok_p1 && op1 == 1 && !vis_before && n_app == 1 && vis_after &&
                   wal_after_commit == wal_after_prep + 1;

    // Crash recovery: re-open `core` from `dev` via `recover` (NOT `open_sim` which formats!) -> `vsr/k1` re-materialized!
    var core_r = gfork_core::GforkCore { .. };
    gfork_core::reset_core_state(core_r, core.cfg);
    assert(gfork_core::recover(core_r, dev, sm));
    var rep_r = gfork_vsr::VsrReplica { .. };
    let rec_ok = gfork_vsr::vsr_recover(rep_r, core_r, dev, sm, 0, 3);
    let bi_b = gfork_core::arena_index_find(core_r.hot_buckets, core_r.hot_nodes[..], core_r.kv_arena[..], 1, "vsr/k1", false);
    let vis_rec = bi_b >= 0 && core_r.hot_nodes[bi_b].active &&
                  core_r.kv_arena[core_r.hot_nodes[bi_b].v_off..core_r.hot_nodes[bi_b].v_off + core_r.hot_nodes[bi_b].v_len] == "payload_alpha";

    // 5b. `AtomicSnap<RoutingTableSnap>` (`shard_router`) + `AtomicSnap<TierARuleSnap>` (`pattern_rag`)!
    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 4);
    shard_router::router_set_shard(rt, 0, 1, 2, true);
    var rsnap = shard_router::router_snap_init(rt);
    let d1 = shard_router::route_write_snap(rsnap, "acct/42");
    shard_router::router_set_shard(rt, 0, 3, 4, true);
    let gen = shard_router::router_snap_publish(rsnap, rt);
    let d2 = shard_router::route_write_snap(rsnap, "acct/42");
    let snap_r_ok = gen >= 1 && d1.shard_id == d2.shard_id && d2.node_id >= 0;

    var rag = gfork_evolve::PatternRag {};
    var s_idx = gfork_search::SearchIndex {};
    var s_lex = gfork_search::LexicalIndex {};
    let _ = gfork_evolve::rag_init(rag, s_idx, s_lex);
    let g_rag = gfork_evolve::rag_publish_tier_a_snap(rag);
    let s_rag = gfork_evolve::rag_tier_a_snap_read(rag);
    let snap_rag_ok = g_rag >= 1 && s_rag.count == 0;

    test::check(s, "cp127_1x_vsr_prepare_commit_recovery_and_atomic_snaps",
                one_x_ok && rec_ok && vis_rec && rep_r.applied_no == 1 && snap_r_ok && snap_rag_ok);
}

// ---- Test 6: `43D-1` (Pulled `50B`: Native `coro fn` AMAC + Zero-`trusted` Slice-Bound Witnesses) ----
fn test_6_pulled_50b_coro_fn_amac_and_zero_trusted_witnesses(s: test::Suite&) {
    // 6a. `ilp::interleave_coro_fn<8>` multiplexing live stackless `coro fn` over 1M-entry pointer-chase!
    const N_ARR: i64 = 1048576; // 4 MiB array (> L2)
    const MASK: i64 = N_ARR - 1;
    var arr: i32[>..] = [];
    arr.resize(N_ARR, 0);
    for i in 0..N_ARR {
        arr[i] = (((i as u64) * 2654435761 + 1013904223) & (MASK as u64)) as! i32;
    }
    const N_Q: i64 = 4096;
    var ref_sum: i64 = 0;
    for q in 0..N_Q {
        var idx = (q * 997) & MASK;
        for _ in 0..4 { idx = arr[idx] & MASK; }
        ref_sum += arr[idx];
    }
    var amac_sum: i64 = 0;
    let arr_v = arr[..];
    ilp::interleave_coro_fn<8, chase4_coro>(N_Q) { idx, is_done, frame =>
        if !is_done {
            frame = chase4_coro { arr: arr_v, mask: MASK, start: idx * 997 };
        } else {
            amac_sum += result(frame);
        }
    };
    // Also verify synchronous zero-yield `coro fn` inside `interleave_coro_fn<8>` (0 OOB when `n < W` or `n >= W`!)
    var sync_sum: i64 = 0;
    var sync_cnt: i64 = 0;
    ilp::interleave_coro_fn<8, sync_immediate_coro>(5) { idx, is_done, frame =>
        if !is_done { frame = sync_immediate_coro { v: idx }; }
        else { sync_sum += result(frame); sync_cnt += 1; }
    };
    let coro_ok = amac_sum == ref_sum && amac_sum != 0 && sync_cnt == 5 && sync_sum == 25;

    // 6b. Zero-`trusted` Slice-Bound Witnesses: `ValidUtf8Slice`, `AsciiSlice`, `json::decode_utf8_slice`,
    //     `SortedI64Slice`, `NoNullNoNanF64Slice`!
    let good_json = "{\"user\":\"alice\",\"score\":42,\"ok\":true}";
    let u_ok_w, u_ok = http::validate_utf8_slice(good_json);
    let bad_utf8: u8[3] = [0xC0, 0xAF, 0x41]; // overlong invalid UTF-8
    let _, u_bad = http::validate_utf8_slice(bad_utf8[..]);
    let a_ok_w, a_ok = http::validate_ascii_slice("hello_world_123");
    let bad_asc: u8[2] = [0x41, 0x80];
    let _, a_bad = http::validate_ascii_slice(bad_asc[..]);
    var jp = JsonPayload {};
    let j_dec_ok = json::decode_utf8_slice(u_ok_w, jp);
    let j_ok = j_dec_ok && jp.user[..] == "alice" && jp.score == 42 && jp.ok;

    let sorted_a: i64[4] = [-10, 0, 5, 100];
    let unsort_a: i64[4] = [1, 5, 3, 9];
    let _, s_ok = gfork_columns::validate_sorted_i64(sorted_a[..]);
    let _, s_bad = gfork_columns::validate_sorted_i64(unsort_a[..]);
    let fin_f: f64[3] = [-0.0, 1.5, 99.25];
    let nan_f: f64[2] = [1.0, 0.0 / 0.0];
    let inf_f: f64[2] = [1.0, 1.0 / 0.0];
    let _, f_ok = gfork_columns::validate_finite_f64(fin_f[..]);
    let _, f_bad = gfork_columns::validate_finite_f64(nan_f[..]);
    let _, inf_bad = gfork_columns::validate_finite_f64(inf_f[..]);

    test::check(s, "pulled_50b_coro_fn_amac_and_zero_trusted_slice_witnesses",
                coro_ok && u_ok && !u_bad && a_ok && http::ascii_bytes(a_ok_w) == "hello_world_123" &&
                !a_bad && j_ok && s_ok && !s_bad && f_ok && !f_bad && !inf_bad);
}

// ---- Test 7: `43D-2a` (`gfork_wire` LZ4 + `DbrRope`, `learner` cross-AZ LZ4/Zstd + auto-bail) ----
fn test_7_wire_lz4_dbr_and_learner_cross_az_compression(s: test::Suite&) {
    var sm = sim::Sim { .. };
    sim::init_seed(sm, 4307, 40000);
    var dev = storage_sim::SimBlockDev { .. };
    var core = gfork_core::GforkCore { .. };
    var kv = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv, core, dev, sm, gfork_kv::KvConfig { .. }));

    // Build 3 KiB compressible payload -> `encode_req_lz4` sets `WIRE_FLAG_LZ4` and shrinks on the wire!
    var big_pay: u8[>..] = [];
    for _ in 0..96 { big_pay.append("gfork_wire_lz4_compressible_rec_"); } // 3072 B
    var rx: u8[>..] = [];
    gfork_wire::encode_req_lz4(gfork_wire::OP_SET, 1, "lz4/k1", big_pay[..], rx);
    let shrunk_req = rx.len < big_pay.len / 2;
    gfork_wire::encode_req(gfork_wire::OP_GET, 2, "lz4/k1", "", rx);
    var tx: u8[>..] = [];
    let cons, had_err = gfork_wire::dispatch_wire_pipeline(kv, core, dev, sm, rx[..], tx);
    var p: i64 = 0; var st1: u8 = 0; var r1: u32 = 0; var l1: u64 = 0; var d1: u8[>..] = [];
    var st2: u8 = 0; var r2: u32 = 0; var l2: u64 = 0; var d2: u8[>..] = [];
    let ok1 = gfork_wire::decode_resp_val(tx[..], p, st1, r1, l1, d1);
    let ok2 = gfork_wire::decode_resp_val(tx[..], p, st2, r2, l2, d2);

    // Corrupt LZ4 payload MUST fail closed with `BAD_LZ4`!
    var bad_rx: u8[>..] = [];
    let bogus: u8[10] = [0x00, 0x04, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
    gfork_wire::encode_req_flags(gfork_wire::OP_SET, gfork_wire::WIRE_FLAG_LZ4, 3, "lz4/bad", bogus[..], bad_rx);
    var bad_tx: u8[>..] = [];
    let _, bad_err = gfork_wire::dispatch_wire_pipeline(kv, core, dev, sm, bad_rx[..], bad_tx);
    var bp: i64 = 0; var bst: u8 = 0; var brid: u32 = 0; var blsn: u64 = 0; var bvo: i64 = 0; var bvl: i64 = 0;
    let ok_bad = gfork_wire::decode_resp(bad_tx[..], bp, bst, brid, blsn, bvo, bvl) &&
                 bad_err && bst == gfork_wire::ST_ERR && bad_tx[bvo..bvo + bvl] == "BAD_LZ4";

    // `encode_resp_lz4` + `decode_resp_val` + `wire_admit_request` (`DbrRope`)!
    var rlz: u8[>..] = [];
    gfork_wire::encode_resp_lz4(gfork_wire::ST_OK, 9, 77, big_pay[..], rlz);
    var rp: i64 = 0; var rst: u8 = 0; var rrid: u32 = 0; var rlsn: u64 = 0; var rdec: u8[>..] = [];
    let ok_rlz = rlz.len < big_pay.len / 2 &&
                 gfork_wire::decode_resp_val(rlz[..], rp, rst, rrid, rlsn, rdec) &&
                 rdec[..] == big_pay[..];
    var rope = ilp::dbr_new();
    ilp::dbr_publish_permille(rope, 800); // Yellow pressure (500..850, 85.7% drop): OP_VSR_MSG admitted, OP_GET shed!
    let dbr_ok = gfork_wire::wire_admit_request(rope, gfork_wire::OP_VSR_MSG, 1) &&
                 !gfork_wire::wire_admit_request(rope, gfork_wire::OP_GET, 1);

    // 7b. `learner`: Cross-AZ `OP_WAL_PUSH` with LZ4 & Zstd + incompressible auto-bail!
    let ok_arc = core.wal_archive.len >= 1024;
    var wval_lz4: u8[>..] = [];
    var wval_zstd: u8[>..] = [];
    let ok_wl = learner::encode_wal_push_val(core.wal_archive_base_lsn, 0, core.wal_archive[..], learner::WalCompressMode.Lz4, wval_lz4);
    let ok_wz = learner::encode_wal_push_val(core.wal_archive_base_lsn, 0, core.wal_archive[..], learner::WalCompressMode.Zstd, wval_zstd);
    let tag_lz4 = binary::u64le(wval_lz4[..], 8) >> 62;
    let tag_zstd = binary::u64le(wval_zstd[..], 8) >> 62;

    // Apply Zstd-compressed `OP_WAL_PUSH` onto fresh learner!
    var sm2 = sim::Sim { .. }; sim::init_seed(sm2, 4308, 40000);
    var dev2 = storage_sim::SimBlockDev { .. };
    var core2 = gfork_core::GforkCore { .. };
    var kv2 = gfork_kv::GforkKV { .. };
    assert(gfork_kv::kv_open_sim(kv2, core2, dev2, sm2, gfork_kv::KvConfig { .. }));
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 101);
    var ltx: u8[>..] = [];
    let ok_apply_z = learner::learner_handle_wal_push(lr, kv2, core2, dev2, sm2, 10, wval_zstd[..], ltx);
    let lv, lf = gfork_kv::kv_get_view(kv2, "lz4/k1");

    // Incompressible pseudo-random 2 KiB bytes MUST auto-bail to `ctag == 0`!
    var rand_b: u8[>..] = []; rand_b.resize(2048, 0);
    var rng: u64 = 0x123456789ABCDEF;
    for i in 0..2048 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        rand_b[i] = (rng & 0xFF) as! u8;
    }
    var wval_rnd: u8[>..] = [];
    let ok_wr = learner::encode_wal_push_val(0, 0, rand_b[..], learner::WalCompressMode.Lz4, wval_rnd);
    let bail_ok = ok_wr && (binary::u64le(wval_rnd[..], 8) >> 62) == 0;

    let t7_ok = shrunk_req && cons == rx.len && !had_err && ok1 && ok2 && st1 == gfork_wire::ST_OK &&
                st2 == gfork_wire::ST_OK && d2[..] == big_pay[..] && ok_bad && ok_rlz && dbr_ok &&
                ok_arc && ok_wl && ok_wz && tag_lz4 == 1 && tag_zstd == 2 &&
                ok_apply_z && lf && lv == big_pay[..] && bail_ok;
    test::check(s, "wire_lz4_dbr_and_learner_cross_az_lz4_zstd_auto_bail", t7_ok);
}

// ---- Test 8: `43D-2b` (`s3_dr` Zstd-before-AEAD + MMR + FastCDC shifted dedup + `sse` Zstd-Dict/dedup) ----
fn test_8_s3_dr_fastcdc_mmr_and_sse_zstd_dict_dedup(s: test::Suite&) {
    var store = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(store, 4308, storage_sim::SimS3Faults {});
    var aead = s3_dr::AeadCfg { enabled: true, key32: [0x42; 32], tenant_id: 1, epoch: 1 };

    // 8a. FastCDC shifted-insert dedup (`>= 3x` fewer chunks uploaded on 2nd backup even with AEAD enabled!)
    var blob1: u8[>..] = [];
    var rng: u64 = 0xCAFEBABE13370001;
    // Construct 64 KiB structured blob (deterministic pseudo-random bytes so FastCDC cut points are realistic).
    blob1.resize(65536, 0);
    for i in 0..65536 {
        rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
        blob1[i] = (rng & 0xFF) as! u8;
    }
    var digs1: u8[32][>..] = []; var fl1: u8[>..] = []; var root1: u8[32] = [0; 32];
    let up1, ok_b1 = s3_dr::fastcdc_backup_blob(store, aead, blob1[..], digs1, fl1, root1);

    // Insert 512 bytes at the VERY FRONT of `blob1` -> fixed-size chunking would re-upload 100%, FastCDC dedups >= 3x!
    var blob2: u8[>..] = [];
    for i in 0..512 { blob2.push((i & 0xFF) as! u8); }
    blob2.append(blob1[..]);
    var digs2: u8[32][>..] = []; var fl2: u8[>..] = []; var root2: u8[32] = [0; 32];
    let up2, ok_b2 = s3_dr::fastcdc_backup_blob(store, aead, blob2[..], digs2, fl2, root2);

    var rest1: u8[>..] = [];
    var rest2: u8[>..] = [];
    let ok_r1 = s3_dr::fastcdc_restore_blob(store, aead, digs1[..], fl1[..], rest1);
    let ok_r2 = s3_dr::fastcdc_restore_blob(store, aead, digs2[..], fl2[..], rest2);
    let cdc_ok = ok_b1 && ok_b2 && ok_r1 && ok_r2 && rest1[..] == blob1[..] && rest2[..] == blob2[..] &&
                 up1 >= 6 && up2 * 3 <= up1 && root1[..] != root2[..];

    // 8b. `s3_dr` `s3_publish_lag_rope` (`DbrRope`)!
    var s3_rope = ilp::dbr_new();
    let load_hi = s3_dr::s3_publish_lag_rope(s3_rope, 1000, 100, 1000);
    let rope_ok = load_hi == 900;

    // 8c. `sse::SharedStream` Zstd-Dict + 0-byte identical-tick skip + `shared_admit_dbr`!
    var ss = sse::SharedStream { per_frame_compress: true, dedup_identical: true };
    let slot0, _ = sse::shared_subscribe(ss, "zstd");
    let proof = sse::prove_shared_view(true);
    let dict_sample = "data: {\"event\":\"price_tick\",\"symbol\":\"GFORK-USD\",\"bid\":123.45,\"ask\":123.50,\"vol\":1000}\n\n";
    let ok_dict = sse::shared_set_zstd_dict(ss, dict_sample);
    let tick1 = "data: {\"event\":\"price_tick\",\"symbol\":\"GFORK-USD\",\"bid\":123.45,\"ask\":123.50,\"vol\":1001}\n\n";
    let n1 = sse::shared_broadcast(ss, proof, tick1, 1);
    let n2 = sse::shared_broadcast(ss, proof, tick1, 2); // Identical -> 0-byte skip!
    let tick2 = "data: {\"event\":\"price_tick\",\"symbol\":\"GFORK-USD\",\"bid\":123.46,\"ask\":123.51,\"vol\":1002}\n\n";
    let n3 = sse::shared_broadcast(ss, proof, tick2, 3);
    var sse_rope = ilp::dbr_new();
    ilp::dbr_publish_permille(sse_rope, 800); // Yellow pressure (500..850): priority_hi admitted, low-priority shed!
    let sse_ok = slot0 >= 0 && ok_dict && n1 == 1 && n2 == 0 && ss.skipped_identical == 1 && n3 == 1 &&
                 sse::shared_admit_dbr(sse_rope, "/events", true, 1) &&
                 !sse::shared_admit_dbr(sse_rope, "/events", false, 1);

    test::check(s, "s3_dr_fastcdc_shifted_dedup_aead_and_sse_zstd_dict_dedup",
                cdc_ok && rope_ok && sse_ok);
}

// ---- Test 9: `43D-3a` (`bitunpack_u32_bw<const BW>`, FSST `>= 2x` + compressed predicates, ALP bit-exact `>= 2x`) ----
fn test_9_columns_bitunpack_bw_fsst_and_alp(s: test::Suite&) {
    // 9a. `bitunpack_u32_bw<7>` & `<13>` + fused `encode_for_u32` parity!
    var vals13: u32[>..] = [];
    for i in 0..512 { vals13.push((10000 + ((i * 37) & 8191)) as! u32); }
    var fenc: u8[>..] = [];
    gfork_columns::encode_for_u32(vals13[..], fenc);
    var fdec: u32[>..] = [];
    let ok_fdec = gfork_columns::decode_for_u32(fenc[..], fdec);
    var bw_out: u32[>..] = []; bw_out.resize(512, 0);
    var bw_pos: i64 = 9;
    let ok_bw13 = gfork_columns::bitunpack_u32_bw<13>(fenc[..], bw_pos, 512, bw_out[..]);
    var for_ok = ok_fdec && ok_bw13 && fdec.len == 512;
    for i in 0..512 {
        if fdec[i] != vals13[i] || bw_out[i] + 10000 != vals13[i] { for_ok = false; break; }
    }

    // 9b. FSST (VLDB '20): `>= 2.0x` ratio, 100% single-row random decode, exact compressed `eq` & `prefix`!
    var flat_strs: u8[>..] = [];
    var str_offs: i64[>..] = [0];
    var raw_bytes: i64 = 0;
    for i in 0..256 {
        let host = if (i & 3) == 0 { "https://api.gfork.dev/v1/tenants/alpha/orders/" }
                   else if (i & 3) == 1 { "https://api.gfork.dev/v1/tenants/beta/invoices/" }
                   else if (i & 3) == 2 { "https://cdn.gfork.dev/static/assets/images/logo_" }
                   else { "https://metrics.gfork.dev/v2/clusters/us-east/node_" };
        let st = str(host, 1000 + i, ".json");
        raw_bytes += st.len;
        flat_strs.append(st[..]);
        str_offs.push(flat_strs.len);
    }
    var slices: (const u8[:])[>..] = [];
    for i in 0..256 { slices.push(flat_strs[str_offs[i]..str_offs[i + 1]]); }
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "url", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(tbl, 256);
    gfork_columns::append_str_chunk_fsst(tbl, slices[..]);
    let cm = gfork_columns::chunk_at(tbl, 0, 0);
    let comp_bytes = tbl.str_data.len;
    var fsst_ok = cm.codec == gfork_columns::Codec.Fsst && comp_bytes * 2 <= raw_bytes;
    var dec_row: u8[>..] = [];
    for i in 0..256 {
        if !gfork_columns::fsst_get_row(tbl, cm, i, dec_row) || dec_row[..] != slices[i] {
            fsst_ok = false; break;
        }
    }
    // Compressed-domain equality (`filter_str_eq`), `filter_str_fsst_prefix`, `filter_str_contains` & `filter_str_regex`!
    let m_eq = gfork_columns::filter_str_eq(tbl, cm, slices[42]);
    let m_miss = gfork_columns::filter_str_eq(tbl, cm, "https://api.gfork.dev/nonexistent");
    let m_pref = gfork_columns::filter_str_fsst_prefix(tbl, cm, "https://api.gfork.dev/v1/tenants/alpha/");
    let m_cont = gfork_columns::filter_str_contains(tbl, cm, "/tenants/beta/invoices/");
    fsst_ok = fsst_ok && gfork_columns::sel_count(m_eq) == 1 && gfork_columns::sel_get(m_eq, 42) &&
              gfork_columns::sel_count(m_miss) == 0 && gfork_columns::sel_count(m_pref) == 64 &&
              gfork_columns::sel_count(m_cont) == 64;

    // 9c. ALP (SIGMOD '24): `>= 2.0x` ratio + 100% bit-exact lossless incl. `-0.0`, `+0.0`, NaN, +Inf, -Inf!
    var fvals: f64[>..] = [];
    for i in 0..1024 {
        fvals.push((10000 + (i * 13 % 5000)) * 0.01); // 2-decimal prices: 100.00..149.99
    }
    // Inject nasty IEEE-754 edge cases as sparse exceptions!
    fvals[7] = -0.0;
    fvals[8] = 0.0;
    fvals[9] = 0.0 / 0.0;    // NaN
    fvals[10] = 1.0 / 0.0;   // +Inf
    fvals[11] = -1.0 / 0.0;  // -Inf
    fvals[12] = 1.234567890123456e120;
    var alp_enc: u8[>..] = [];
    let ok_aenc = gfork_columns::alp_encode_f64(fvals[..], alp_enc);
    var alp_dec: f64[>..] = [];
    let ok_adec = gfork_columns::alp_decode_f64(alp_enc[..], alp_dec);
    var alp_ok = ok_aenc && ok_adec && alp_dec.len == fvals.len && alp_enc.len * 2 <= fvals.len * 8;
    for i in 0..fvals.len {
        if binary::bits_of_f64(alp_dec[i]) != binary::bits_of_f64(fvals[i]) {
            alp_ok = false; break;
        }
    }

    // Forged 17-byte ALP allocation bomb (`n = 67108864`, `bw = 8`) MUST fail BEFORE allocating!
    var bomb: u8[17] = [0; 17];
    binary::put_u32le(bomb[..], 0, 67108864);
    bomb[6] = 8;
    var bomb_out: f64[>..] = [];
    let bomb_rej = !gfork_columns::alp_decode_f64(bomb[..], bomb_out) && bomb_out.len == 0;

    test::check(s, "columns_bitunpack_const_bw_fsst_2x_and_alp_bitexact_2x",
                for_ok && fsst_ok && alp_ok && bomb_rej);
}

// ---- Test 10: `43D-3b` (Exact 128-bit `PgmIndex128` > 2^53 + `f64` + Phase-44 callbacks) ----
fn test_10_columns_exact_u128_pgm_and_phase44_callbacks(s: test::Suite&) {
    // Keys STRICTLY > 2^53 (where `f64` slopes lose 10+ bits of precision!), plus duplicates & I64_MIN/I64_MAX!
    var keys: i64[>..] = [];
    keys.push(-9223372036854775807);
    let base: i64 = 1 << 60; // 1.15e18 >> 2^53!
    for i in 0..2000 {
        let k = base + i * 7 + ((i * i) >> 6);
        keys.push(k);
        if i % 17 == 0 { keys.push(k); keys.push(k); } // duplicate runs!
    }
    keys.push(9223372036854775807);

    let sw, ok_sw = gfork_columns::validate_sorted_i64(keys[..]);
    let pgm = gfork_columns::pgm_build_i64(sw, 8);
    var pgm_ok = ok_sw && pgm.segs.len > 0 && pgm.segs.len < keys.len / 4;

    // Reference exact `lower_bound` parity across every key, key-1, key+1, and extremes!
    fn ref_lb(a: const i64[:], tgt: i64) -> i64 {
        var lo: i64 = 0; var hi = a.len;
        while lo < hi {
            let mid = lo + ((hi - lo) >> 1);
            if a[mid] < tgt { lo = mid + 1; } else { hi = mid; }
        }
        return lo;
    }
    var step: i64 = 0;
    while step < keys.len {
        let k = keys[step];
        if gfork_columns::pgm_lower_bound_i64(pgm, sw, k) != ref_lb(keys[..], k) { pgm_ok = false; break; }
        if k > -9223372036854775807 {
            if gfork_columns::pgm_lower_bound_i64(pgm, sw, k - 1) != ref_lb(keys[..], k - 1) { pgm_ok = false; break; }
        }
        if k < 9223372036854775807 {
            if gfork_columns::pgm_lower_bound_i64(pgm, sw, k + 1) != ref_lb(keys[..], k + 1) { pgm_ok = false; break; }
        }
        step += 13;
    }

    // `PgmIndex128` over `NoNullNoNanF64Slice`!
    var fks: f64[>..] = [];
    for i in 0..500 { fks.push(-100.0 + i * 0.5); }
    let fw, ok_fw = gfork_columns::validate_finite_f64(fks[..]);
    let pgm_f, ok_pf = gfork_columns::pgm_build_f64(fw, 8);
    let lb_f = gfork_columns::pgm_lower_bound_f64(pgm_f, fw, 0.0); // index 200 (-100 + 200*0.5 = 0.0)
    let f_pgm_ok = ok_fw && ok_pf && lb_f == 200;

    // Phase-44 generic callback hooks (`0` `stdlib/ -> packages/` imports!)
    let chosen = gfork_columns::select_codec_with(gfork_columns::ColType.Str, 2048, 2000, 48) { ct, nr, de, al =>
        if ct == gfork_columns::ColType.Str && de > 1024 && al >= 24 { gfork_columns::Codec.Fsst }
        else { gfork_columns::Codec.Dict }
    };
    let pids: i32[3] = [10, 20, 30];
    var pord: i32[>..] = [];
    gfork_columns::order_predicates_with(pids[..], pord) { pid =>
        if pid == 20 { 0.05 } else if pid == 30 { 0.20 } else { 0.80 }
    };
    let cb_ok = chosen == gfork_columns::Codec.Fsst && pord.len == 3 &&
                pord[0] == 20 && pord[1] == 30 && pord[2] == 10;

    test::check(s, "columns_exact_u128_pgm_gt_2p53_and_phase44_callbacks",
                pgm_ok && f_pgm_ok && cb_ok);
}

// ---- Test 11: `43D-3c` (`rg_digest` + `RgCompactMmr` RFC-6962 parity & Unified `egraph` DBSP/Columns) ----
fn test_11_columns_rg_mmr_parity_and_unified_egraph(s: test::Suite&) {
    var t1 = gfork_columns::Table {};
    var t2 = gfork_columns::Table {};
    gfork_columns::table_add_col(t1, "x", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(t2, "x", gfork_columns::ColType.I64, false);

    var ref_mmr = merkle_log::CompactMmr {};
    merkle_log::compact_init(ref_mmr);
    var mmr_ok = true;
    for rg in 0..5 {
        var col: i64[>..] = [];
        for j in 0..16 { col.push(rg * 100 + j); }
        gfork_columns::push_rg_header(t1, 16);
        gfork_columns::append_i64_chunk(t1, col[..]);
        let d1 = gfork_columns::seal_rg_digest(t1, rg);
        let _ = merkle_log::compact_append_leaf_digest(ref_mmr, d1);
        let r_col = gfork_columns::rg_mmr_root(t1.rg_mmr);
        let r_ref = merkle_log::compact_root(ref_mmr);
        if r_col[..] != r_ref[..] { mmr_ok = false; }

        if rg == 3 { col[5] = 999999; }
        gfork_columns::push_rg_header(t2, 16);
        gfork_columns::append_i64_chunk(t2, col[..]);
        let _ = gfork_columns::seal_rg_digest(t2, rg);
    }
    var diff_same: i64[>..] = [];
    var diff_chg: i64[>..] = [];
    let ns = gfork_columns::table_diff_rgs(t1, t1, diff_same);
    let nc = gfork_columns::table_diff_rgs(t1, t2, diff_chg);
    let diff_ok = ns == 0 && nc == 1 && diff_chg[0] == 3;

    // Unified `egraph`: `OP_PROJECT` fusion, `OP_DELTA` DBSP pushdown (Abelian only!), PK self-join elim!
    var eg = egraph::EGraph {};
    let sc = egraph::add_scan(eg, 1);
    let self_pk = egraph::add_pk_join(eg, sc, sc, 1); // redundant PK self-join -> Scan(1)!
    let self_nonpk = egraph::add_join(eg, sc, sc, 1); // non-PK self-join MUST NOT be eliminated!
    let p1 = egraph::add_project(eg, self_pk, 0xFF);
    let p2 = egraph::add_project(eg, p1, 0x0F); // fused project -> Project(0x0F, Scan(1))!
    let ag = egraph::add_agg(eg, p2, 1); // linear Abelian agg
    let dl = egraph::add_delta(eg, ag, 1); // DBSP pushes Delta down onto Scan(1) -> O(1) cost!
    let ag_nonlin = egraph::add_agg(eg, sc, 99); // non-linear agg (e.g. MAX/DISTINCT) MUST NOT commute with Delta!
    let dl_nonlin = egraph::add_delta(eg, ag_nonlin, 1);
    let _ = egraph::saturate(eg, 8);
    let best, cost = egraph::extract_best(eg, dl);
    let best_nl, cost_nl = egraph::extract_best(eg, dl_nonlin);
    let self_elim = egraph::find(eg, self_pk) == egraph::find(eg, sc) &&
                    egraph::find(eg, self_nonpk) != egraph::find(eg, sc);

    let vop, vcost = gfork_views::plan_view_egraph(gfork_views::VIEW_OP_SUM, true, 0x3);
    // Incremental DBSP cost must beat full scan cost (`50`) dramatically; non-linear agg stays >= 50!
    let eg_ok = self_elim && best.op == egraph::OP_AGG && cost < 20 &&
                best_nl.op == egraph::OP_DELTA && cost_nl >= 50 &&
                vop == egraph::OP_AGG && vcost < 25 &&
                ColdSplitOrderSum_PLAN_OP == egraph::OP_AGG && ColdSplitOrderSum_PLAN_COST < 25;

    test::check(s, "columns_rg_mmr_rfc6962_parity_and_unified_egraph_dbsp",
                mmr_ok && diff_ok && eg_ok);
}

fn main() {
    var s = test::begin(4300);
    test_1_cp121_gfork_core_single_probe_and_manifest(s);
    test_2_cp122b_records_cold_split_and_dt_field_access(s);
    test_3_cp123_pure_avx2_gt_f32_and_const_w_coros(s);
    test_4_cp210_swisstable_kv_amac_join_and_ledger_h2(s);
    test_5_cp127_staged_tx_1x_vsr_wal_and_atomic_snap(s);
    test_6_pulled_50b_coro_fn_amac_and_zero_trusted_witnesses(s);
    test_7_wire_lz4_dbr_and_learner_cross_az_compression(s);
    test_8_s3_dr_fastcdc_mmr_and_sse_zstd_dict_dedup(s);
    test_9_columns_bitunpack_bw_fsst_and_alp(s);
    test_10_columns_exact_u128_pgm_and_phase44_callbacks(s);
    test_11_columns_rg_mmr_parity_and_unified_egraph(s);
    assert(test::finish(s, "phase43d_verify") == 0);
}
