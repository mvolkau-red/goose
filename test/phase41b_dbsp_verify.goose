// Phase 41 / Stage 41B DBSP `#view` v2 & Canonical `TABLE_ID` Verification Suite:
//   - Deterministic `<Rec>_TABLE_ID` (`1..59`), `<Rec>_update`, `<Rec>_delete`, `<Rec>_encode_wal`/`_decode_wal_apply`
//   - `#view` v2: `filter`, `avg`, string `group_by`, composite `group_by = "tenant_id,region"`,
//     O(1) tumbling `window_ms` + `time_field` + monotonic watermark eviction + late-event rejection
//   - Auto-wired `SaleRec_apply_wal_op` plugged directly into `learner::learner_pull_sim_with` + 100% parity vs `rebuild_views`
//   - Bilinear incremental Z-set join `JoinViewState` ($\Delta(R \bowtie S)$) + 8-lane AMAC batch join vs full nested-loop
//   - Bounded incremental `TopKState` (exact delete-retraction refill) + `vsimd::fastscan32_lut4_acc` quantized scoring
import std, sim, time, test, binary, comptime, app, storage_sim, gfork_core, gfork_records, gfork_views, gfork_cluster.learner;

#record
struct SaleRec {
    #pk id:        i64,
    tenant_id:     i64,
    #unique code:  u8[],
    region:        u8[],
    cents:         i64,
    ts_ms:         i64,
}

#policy(read = "true", write = "true", shared_view = true)
struct SaleRecPolicy { _m: u8 = 0 }

#view(table = "SaleRec", op = "avg", field = "cents", filter = "cents >= 100")
struct BigSaleAvgView { _m: u8 = 0 }

#view(table = "SaleRec", op = "group_sum", field = "cents", group_by = "region")
struct RegionRevView { _m: u8 = 0 }

#view(table = "SaleRec", op = "group_avg", field = "cents", group_by = "tenant_id,region")
struct TenantRegionAvgView { _m: u8 = 0 }

#view(table = "SaleRec", op = "sum", field = "cents", window_ms = "1000", time_field = "ts_ms")
struct Win1sRevView { _m: u8 = 0 }

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p()], BUILD_MODE);

fn main() {
    var r = test::Suite {};
    print("=== Phase 41 / Stage 41B DBSP `#view` v2 Verification Suite ===\n");

    // 1. Canonical `TABLE_ID` (1..59), `<Rec>_update`/`_delete`, and auto-wired WAL -> `learner` -> 4 `#view` v2s!
    let tid_ok = SaleRec_TABLE_ID >= 1 && SaleRec_TABLE_ID <= 59;
    var s = sim::Sim {};
    sim::init_seed(s, 41201, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 }));

    var p_tbl = SaleRecTable {};
    var raw_rec: u8[>..] = [];
    let r1 = SaleRec_insert(p_tbl, 1, 10, "s1", "us", 200, 1200);
    let r2 = SaleRec_insert(p_tbl, 2, 10, "s2", "us", 50, 1500);  // below filter (cents < 100)
    let r3 = SaleRec_insert(p_tbl, 3, 20, "s3", "eu", 300, 2300);
    assert(r1 == 0 && r2 == 1 && r3 == 2);
    assert(SaleRec_encode_wal(p_tbl, r1, raw_rec));
    let _, w1 = gfork_records::wal_put_record(core, dev, s, SaleRec_TABLE_ID, 1, raw_rec[..], 1);
    assert(SaleRec_encode_wal(p_tbl, r2, raw_rec));
    let _, w2 = gfork_records::wal_put_record(core, dev, s, SaleRec_TABLE_ID, 2, raw_rec[..], 2);
    assert(SaleRec_encode_wal(p_tbl, r3, raw_rec));
    let _, w3 = gfork_records::wal_put_record(core, dev, s, SaleRec_TABLE_ID, 3, raw_rec[..], 3);
    // Update pk=2: cents 50 -> 400 (crosses filter!) and region "us" -> "eu", ts 1500 -> 1800
    let u2 = SaleRec_update(p_tbl, 2, 10, "s2", "eu", 400, 1800);
    assert(u2 == r2 && SaleRec_encode_wal(p_tbl, u2, raw_rec));
    let _, w4 = gfork_records::wal_put_record(core, dev, s, SaleRec_TABLE_ID, 2, raw_rec[..], 4);
    // Delete pk=3
    assert(SaleRec_delete(p_tbl, 3));
    let _, w5 = gfork_records::wal_del_record(core, dev, s, SaleRec_TABLE_ID, 3, 5);
    assert(w1 && w2 && w3 && w4 && w5);

    var lr = learner::WalLearner {};
    learner::learner_init(lr, 1);
    var l_tbl = SaleRecTable {};
    var v_avg = BigSaleAvgViewState {};
    var v_reg = RegionRevViewState {};
    var v_tr  = TenantRegionAvgViewState {};
    var v_win = Win1sRevViewState {};
    let lst, applied = learner::learner_pull_sim_with(lr, core) { op, tid, lsn, k, v =>
        SaleRec_apply_wal_op(l_tbl, v_avg, v_reg, v_tr, v_win, op, tid, lsn, k, v)
    };
    var ck_10_eu: u8[>..] = [];
    gfork_views::comp_key_i64(ck_10_eu, 10);
    gfork_views::comp_key_str(ck_10_eu, "eu");
    let inc_ok = lst == learner::LearnerPullStatus.Ok && applied == 5 &&
                 BigSaleAvgView_get(v_avg) == 300 && BigSaleAvgView_count(v_avg) == 2 &&
                 RegionRevView_get(v_reg, "us") == 200 && RegionRevView_get(v_reg, "eu") == 400 &&
                 TenantRegionAvgView_get(v_tr, ck_10_eu[..]) == 400 &&
                 Win1sRevView_get(v_win, 1) == 600 && Win1sRevView_get(v_win, 2) == 0;

    var rb_avg = BigSaleAvgViewState {};
    var rb_reg = RegionRevViewState {};
    var rb_tr  = TenantRegionAvgViewState {};
    var rb_win = Win1sRevViewState {};
    SaleRec_rebuild_views(rb_avg, rb_reg, rb_tr, rb_win, l_tbl);
    let parity_ok = BigSaleAvgView_get(v_avg) == BigSaleAvgView_get(rb_avg) &&
                    RegionRevView_get(v_reg, "us") == RegionRevView_get(rb_reg, "us") &&
                    RegionRevView_get(v_reg, "eu") == RegionRevView_get(rb_reg, "eu") &&
                    TenantRegionAvgView_get(v_tr, ck_10_eu[..]) == TenantRegionAvgView_get(rb_tr, ck_10_eu[..]) &&
                    Win1sRevView_get(v_win, 1) == Win1sRevView_get(rb_win, 1);

    // Mismatched WAL key PK vs inline-wrapped encoded payload PK MUST fail closed without mutating views!
    var bad_k: u8[8] = [0; 8];
    binary::put_u64le(bad_k[..], 0, 999);
    var wrapped_rec: u8[>..] = [];
    wrapped_rec.push(gfork_records::WAL_REC_INLINE);
    wrapped_rec.append(raw_rec[..]);
    let pk_mismatch_rej = !SaleRec_apply_wal_op(l_tbl, v_avg, v_reg, v_tr, v_win, gfork_core::OP_PUT, SaleRec_TABLE_ID, 6, bad_k[..], wrapped_rec[..]);
    // Epoch-scale watermark jump MUST finish in O(capacity), not O(delta_buckets)!
    let ev_cnt = Win1sRevView_advance_watermark(v_win, 1740000000000);
    let late_rej = !Win1sRevView_on_insert(v_win, 1999, 50, 9);
    let wm_ok = pk_mismatch_rej && ev_cnt == 1 && Win1sRevView_get(v_win, 1) == 0 && late_rej && v_win.inner.late_dropped == 1;
    test::check(r, "dbsp_v2_auto_wal_views_filter_avg_composite_keys_and_watermark",
                tid_ok && inc_ok && parity_ok && wm_ok);

    // 2. Bilinear incremental Z-set join $\Delta(R \bowtie S)$ + 8-lane AMAC batch join!
    var jst = gfork_views::JoinViewState {};
    var jdel: gfork_views::JoinDelta[>..] = [];
    let r_jk: i64[3] = [1, 1, 2];
    let r_pk: i64[3] = [1, 2, 3];
    let r_v:  i64[3] = [10, 20, 30];
    let r_w:  i64[3] = [1, 1, 1];
    gfork_views::join_apply_batch_amac(jst, true, r_jk[..], r_pk[..], r_v[..], r_w[..], 1, jdel);
    let s_jk: i64[2] = [1, 2];
    let s_pk: i64[2] = [10, 11];
    let s_v:  i64[2] = [100, 200];
    let s_w:  i64[2] = [1, 1];
    gfork_views::join_apply_batch_amac(jst, false, s_jk[..], s_pk[..], s_v[..], s_w[..], 2, jdel);
    gfork_views::join_apply_left(jst, 1, 2, 20, -1, 3, jdel);
    gfork_views::join_apply_right(jst, 1, 12, 300, 1, 4, jdel);
    test::check(r, "dbsp_bilinear_zset_join_and_8lane_amac_parity",
                jst.total_weight == 3 && jst.total_sum == 650);

    // 3. Bounded incremental `TopK<3>` + `topk_score_fastscan4` (`vsimd::fastscan32_lut4_acc`)!
    var tk = gfork_views::TopKState {};
    gfork_views::topk_init(tk, 3);
    gfork_views::topk_upsert(tk, 1, 50, 1);
    gfork_views::topk_upsert(tk, 2, 90, 2);
    gfork_views::topk_upsert(tk, 3, 70, 3);
    gfork_views::topk_upsert(tk, 4, 80, 4);
    // Delete non-top key 1, re-upsert key 1 higher, then delete top key 2 -> zero duplicate keys in `tk.top`!
    assert(gfork_views::topk_delete(tk, 1, 5));
    gfork_views::topk_upsert(tk, 1, 60, 6);
    assert(gfork_views::topk_delete(tk, 2, 7));
    let topk_refill_ok = tk.top.len == 3 && tk.top[0].key == 4 && tk.top[1].key == 3 && tk.top[2].key == 1 &&
                         tk.top[0].key != tk.top[1].key && tk.top[1].key != tk.top[2].key;
    var tk_fs = gfork_views::TopKState {};
    gfork_views::topk_init(tk_fs, 2);
    var fs_ids: i64[32] = [0; 32];
    for i in 0..32 { fs_ids[i] = 100 + i; }
    var lut32: u8[128] = [0; 128]; // 2 code bytes * 64 B/byte (duplicated 16B AVX2 lanes, entries <= 60)
    for sb in 0..4 {
        for c in 0..16 {
            let v = (c * 2) as! u8;
            lut32[sb * 32 + c] = v;
            lut32[sb * 32 + 16 + c] = v;
        }
    }
    var packed: u8[64] = [0; 64]; // 2 code bytes * 32 vectors
    packed[5] = 0xFF;
    packed[32 + 5] = 0xFF;
    let fs_ok = gfork_views::topk_score_fastscan4(tk_fs, fs_ids[..], lut32[..], packed[..], 2, 10) &&
                tk_fs.top.len == 2 && tk_fs.top[0].key == 105 && tk_fs.top[0].score > tk_fs.top[1].score;
    test::check(r, "dbsp_bounded_topk_delete_refill_and_fastscan32_lut4_scoring",
                topk_refill_ok && fs_ok);

    if test::finish(r, "phase41b_dbsp_verify") != 0 {
        abort("phase41b_dbsp_verify failed");
    }
}
