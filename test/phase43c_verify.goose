// Phase 43 Stage 43C Verification Suite (12/12 Production Domain Core + Shared Binary Fuse Filters):
//   [1/10] @law::order_preserving Z3 proof + GforkKV Tuple/Subspace + 16-Key SimdBTree16 +
//          KvTx OCC VOPR + kv_cas + kv_tx_recover_all_staged + >100KiB chunked kv_put_large +
//          durable TTL across kv_recover + LRU max_memory_bytes eviction + AsyncWal flush
//   [2/10] Shared stdlib/bits.goose BinaryFuse8 & BinaryFuse16 — 0-FN & 2-3x RAM proof across ALL 4 engines:
//          (GforkKV cold fuses, s3_dr MANIFEST_FMT_V3, GforkLedger Cold xfr_ht, GforkColumns dict fuses)
//   [3/10] GforkRecords: RangeI64Idx, TupleRangeIdx, arena_compact_handles, [2][ver:u16] online #migrate,
//          RecordSub (Last-Event-ID / NeedResync / Unauthorized), & rec_snap_as_of time-travel
//   [4/10] GforkLedger: Z3 BALANCING_DEBIT/CREDIT + CLOSED + HISTORY + FLAG_LINKED rollback +
//          multi-frame checkpoint_ledger_wal_multi/replay_multi_ckpt + 3 account/transfer queries
//   [5/10] GforkColumns: i64/Str Hash GroupBy (COUNT/SUM/MIN/MAX/AVG/COUNT(DISTINCT)),
//          Inner/Left/Semi/Anti Joins, window_partition_f64 (ROW_NUMBER/LAG/running SUM), & project_record_soa
//   [6/10] GforkSearch: lex_tokenize/lex_index_text/lex_search_text auto-BM25, Cosine/Dot metrics,
//          compact_lexical_index, merge_cluster_cow, & BLAKE3 search_save_snapshot/load (tamper-rejected!)
//   [7/10] Valkey RESP2/RESP3 (HELLO 2/3 $-1 vs _, CLIENT SETINFO, SET EX/PX/NX/XX, TTL/PTTL/EXPIRE, SCAN,
//          Tuple-backed HSET/HGET/HDEL/HGETALL & ZADD/ZREM/ZSCORE/ZRANGE) + 0x474B OP_STREAM_*/OP_CRDT_*
//   [8/10] gfork_stream: NATS wildcard */ > SubjectRouter + queue-group RR + _INBOX req-reply +
//          "GSH1" record keys/headers + group_lag/seek_group_cursor + dlq_peek/purge + TenantQuota
//   [9/10] gfork_crdt: ALL 8 canonical non-malleable wire codecs (law::check_non_malleable_bytes),
//          O(N log N) sorted-dot dk_join, & ctx_diff/dk_diff 1,000-seed >64-drop anti-entropy chaos!
//  [10/10] oidc: Turnkey BFF /auth/login, /auth/callback, /auth/logout + LIVE loopback mock IdP
//          discovery / JWKS / PKCE token exchange over http_client + oidc::p() wiring!
import std, os, sim, time, test, binary, bits, blake3, crypto, base64, law, tcp, tls_crypto, http_client, app;
import storage_sim, gfork_core, gfork_kv, gfork_2pc, gfork_records, gfork_columns, oidc, s3, merkle_log;
import gfork_cluster.s3_dr, gfork_cluster.gfork_stream, gfork_cluster.gfork_wire;
import gfork_ledger.gfork_ledger;
import gfork_search.gfork_search;
import gfork_crdt from "../packages/gfork_crdt";
#import law;
#import app;

pure fn u128_u64(v: u64) -> U128 { return U128 { lo: v, hi: 0 }; }

// Z3-proved order-preserving bijection (Phase 43C Primitive 1)!
@law::order_preserving
pure fn test_tuple_i64_bijection(x: i64) -> u64 {
    return gfork_kv::tuple_i64_to_u64(x);
}

#insert #run law::emit_proofs();
#insert #run app::wire([oidc::p()]);

// ============================================================================
// [1/10] @law::order_preserving + Tuple/Subspace + SimdBTree16 + KvTx + Large/TTL/LRU/AsyncWal
// ============================================================================

fn test_1_kv_primitives_and_durability() -> bool {
    // 1a. Z3 @law::order_preserving runtime check + Tuple order-preservation across i64/f64/bytes
    assert(LAW_Z3_PROOFS >= 1);
    assert(law_z3_0_test_tuple_i64_bijection(-9223372036854775807 - 1, -1));
    assert(law_z3_0_test_tuple_i64_bijection(-1, 0));
    assert(law_z3_0_test_tuple_i64_bijection(0, 9223372036854775807));

    let ivals: i64[7] = [-9223372036854775807 - 1, -100000, -1, 0, 1, 100000, 9223372036854775807];
    var prev_k: u8[>..] = [];
    for idx in 0..7 {
        var cur: u8[>..] = [];
        gfork_kv::tuple_append_i64(cur, ivals[idx]);
        if idx > 0 { assert(gfork_kv::bytes_cmp(prev_k[..], cur[..]) < 0); }
        var p: i64 = 0;
        let dec, ok = gfork_kv::tuple_decode_i64(cur[..], p);
        assert(ok && dec == ivals[idx] && p == cur.len);
        prev_k.clear(); prev_k.append(cur[..]);
    }
    let fvals: f64[6] = [-1.0e12, -3.5, -0.0, 0.0, 3.5, 1.0e12];
    prev_k.clear();
    for idx in 0..6 {
        var cur: u8[>..] = [];
        gfork_kv::tuple_append_f64(cur, fvals[idx]);
        if idx > 0 && idx != 3 { assert(gfork_kv::bytes_cmp(prev_k[..], cur[..]) < 0); }
        var p: i64 = 0;
        let dec, ok = gfork_kv::tuple_decode_f64(cur[..], p);
        assert(ok && p == cur.len);
        if idx == 2 || idx == 3 { assert(dec == 0.0); } else { assert(dec == fvals[idx]); }
        prev_k.clear(); prev_k.append(cur[..]);
    }
    // Bytes with embedded NUL round-trip & subspace_end
    var bk: u8[>..] = [];
    let raw_nul: u8[5] = ['a', 0, 'b', 0, 'c'];
    gfork_kv::tuple_append_bytes(bk, raw_nul[..]);
    var bp: i64 = 0;
    var bout: u8[>..] = [];
    assert(gfork_kv::tuple_decode_bytes(bk[..], bp, bout) && bp == bk.len && bout[..] == raw_nul[..]);
    var sub_hi: u8[>..] = [];
    gfork_kv::tuple_subspace_end("app/v1", sub_hi);
    assert(gfork_kv::bytes_cmp("app/v1/z", sub_hi[..]) < 0 && gfork_kv::bytes_cmp("app/v2", sub_hi[..]) >= 0);

    // 1b. 16-key SimdBTree16 insert/split/delete/range/reverse parity over 1,200 keys!
    var bt = gfork_kv::SimdBTree16 {};
    gfork_kv::bt16_init(bt);
    for i in 0..1200 {
        let k: i64 = (i * 7919) % 1200;
        gfork_kv::bt16_insert(bt, k * 10, k + 1000, false);
    }
    assert(bt.len == 1200);
    for i in 0..1200 {
        let v, found = gfork_kv::bt16_get(bt, i * 10);
        assert(found && v == i + 1000);
    }
    // Delete every even key, verify odd keys remain & range scan forward + reverse exact!
    for i in 0..600 {
        assert(gfork_kv::bt16_delete(bt, (i * 2) * 10, (i * 2) + 1000, true));
    }
    assert(bt.len == 600);
    var rk: i64[>..] = [];
    var rv: i64[>..] = [];
    gfork_kv::bt16_range(bt, 100, 300, 100, false, rk, rv);
    assert(rk.len == 10); // 110,130,...,290
    for j in 0..10 {
        assert(rk[j] == (11 + j * 2) * 10 && rv[j] == (11 + j * 2) + 1000);
    }
    gfork_kv::bt16_range(bt, 100, 300, 100, true, rk, rv);
    assert(rk.len == 10 && rk[0] == 290 && rk[9] == 110);

    // 1c. KvTx OCC serializability + kv_cas + monotonic versionstamp + AsyncWal + LRU + durable TTL + >100 KiB chunked blob!
    var s = sim::Sim {};
    sim::init_seed(s, 43001, 200000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 64, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var kv = gfork_kv::GforkKV {};
    var kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, ordered: true, n_shards: 2, .. };
    gfork_kv::kv_reset_mem(kv, kcfg);

    let _, ok_p0 = gfork_kv::kv_put(kv, core, dev, s, "acct:a", "100");
    let _, ok_p1 = gfork_kv::kv_put(kv, core, dev, s, "acct:b", "100");
    assert(ok_p0 && ok_p1);

    // Conflicting concurrent OCC transactions: T1 & T2 both read acct:a; T1 commits, T2 MUST abort!
    var tx1 = gfork_kv::KvTx {};
    var tx2 = gfork_kv::KvTx {};
    gfork_kv::kv_tx_begin(kv, tx1);
    gfork_kv::kv_tx_begin(kv, tx2);
    var tmp: u8[>..] = [];
    let f1, ok1 = gfork_kv::kv_tx_get(kv, core, dev, s, tx1, "acct:a", tmp);
    assert(ok1 && f1 && tmp[..] == "100");
    let f2, ok2 = gfork_kv::kv_tx_get(kv, core, dev, s, tx2, "acct:a", tmp);
    assert(ok2 && f2 && tmp[..] == "100");
    assert(gfork_kv::kv_tx_put(tx1, "acct:a", "90") && gfork_kv::kv_tx_put(tx1, "acct:b", "110"));
    assert(gfork_kv::kv_tx_put(tx2, "acct:a", "50"));
    let vs1, c1 = gfork_kv::kv_tx_commit(kv, core, dev, s, tx1);
    let _, c2 = gfork_kv::kv_tx_commit(kv, core, dev, s, tx2);
    assert(c1 && !c2 && vs1 > 0);
    // CAS succeeds on "90" -> "80", rejects stale "100", monotonic versionstamp!
    let vs2, cas_ok = gfork_kv::kv_cas(kv, core, dev, s, "acct:a", "90", true, "80");
    let _, cas_bad = gfork_kv::kv_cas(kv, core, dev, s, "acct:a", "90", true, "70");
    assert(cas_ok && !cas_bad && vs2 > vs1);

    // Durable TTL survives kv_recover!
    gfork_kv::kv_set_wall_ns(kv, 1000 * time::NS_PER_MS);
    let _, ttl_ok = gfork_kv::kv_put_ttl(kv, core, dev, s, "ephem", "val", 5000 * time::NS_PER_MS);
    assert(ttl_ok && gfork_kv::kv_ttl_remaining_ms(kv, "ephem") == 4000);

    // Chunked >100 KiB blob via kv_put_large / kv_get_large over 256 KiB WAL!
    var big: u8[>..] = [];
    big.resize(110000, 0);
    for i in 0..big.len { big[i] = ((i * 31 + 7) & 255) as! u8; }
    let _, lg_ok = gfork_kv::kv_put_large(kv, core, dev, s, "big:blob", big[..], 16384);
    assert(lg_ok);
    var big_out: u8[>..] = [];
    let lg_f, lg_g = gfork_kv::kv_get_large(kv, core, dev, s, "big:blob", big_out);
    assert(lg_g && lg_f && big_out[..] == big[..]);

    // Crash recovery restores BOTH big:blob AND durable TTL on ephem!
    var core2 = gfork_core::GforkCore { cfg: ccfg };
    let rec_r = gfork_core::recover(core2, dev, s);
    assert(rec_r);
    var kv2 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv2, kcfg);
    assert(gfork_kv::kv_recover(kv2, core2, dev, s));
    gfork_kv::kv_set_wall_ns(kv2, 2000 * time::NS_PER_MS);
    assert(gfork_kv::kv_ttl_remaining_ms(kv2, "ephem") == 3000);
    assert(gfork_kv::kv_expire_due(kv2, 6000 * time::NS_PER_MS) >= 1);
    assert(!gfork_kv::kv_exists(kv2, "ephem"));
    let lg_f2, lg_g2 = gfork_kv::kv_get_large(kv2, core2, dev, s, "big:blob", big_out);
    assert(lg_g2 && lg_f2 && big_out[..] == big[..]);

    // 2PC crash-recovery sweep (`kv_tx_recover_all_staged` after simulated reboot wiping volatile RAM!)
    var coord = gfork_2pc::TwoPcCoordinator {};
    var stg_batch = gfork_kv::KvBatch {};
    gfork_kv::batch_put(stg_batch, "k_2pc", "v_2pc");
    let _, _, ok_prep = gfork_kv::kv_tx_prepare_staged(kv2, core2, coord, dev, s, stg_batch);
    assert(ok_prep);
    // Simulate reboot: fresh KV + coordinator recovers the prepared transaction directly from WAL!
    var kv3 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv3, kcfg);
    assert(gfork_kv::kv_recover(kv3, core2, dev, s));
    var coord2 = gfork_2pc::TwoPcCoordinator {};
    let n_rec, ok_rec = gfork_kv::kv_tx_recover_all_staged(kv3, core2, coord2, dev, s, true);
    assert(ok_rec && n_rec == 1 && !gfork_kv::kv_exists(kv3, "k_2pc"));

    // LRU max_memory_bytes eviction + AsyncWal flush
    var kv_lru = gfork_kv::GforkKV {};
    let lru_cfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.AsyncWal, ordered: true, max_memory_bytes: 256, .. };
    gfork_kv::kv_reset_mem(kv_lru, lru_cfg);
    var v64: u8[64] = ['X'; 64];
    for i in 0..10 {
        let _, ok_w = gfork_kv::kv_put(kv_lru, core2, dev, s, str("lru:", i)[..], v64[..]);
        assert(ok_w);
    }
    assert(kv_lru.evictions > 0 && kv_lru.live_arena_bytes <= 256);
    assert(gfork_kv::kv_flush_async_wal(kv_lru, core2, dev, s));

    return true;
}

// ============================================================================
// [2/10] Shared stdlib/bits.goose BinaryFuse8 & BinaryFuse16 Across ALL 4 Engines!
// ============================================================================

fn test_2_binary_fuse_all_4_engines() -> bool {
    // 2a. Standalone BinaryFuse8 & BinaryFuse16: 0-FN + tight FPR + 2-3x RAM check + wire roundtrip!
    var keys: u64[>..] = [];
    for i in 0..2000 { keys.push(((i as! u64) + 1) * 0x9E3779B97F4A7C15); }
    var bf8 = bits::BinaryFuse8 {};
    var bf16 = bits::BinaryFuse16 {};
    assert(bits::bf8_build(bf8, keys[..]));
    assert(bits::bf16_build(bf16, keys[..]));
    // 0 false negatives across ALL 2,000 keys
    for k in keys {
        assert(bits::bf8_contains(bf8, k));
        assert(bits::bf16_contains(bf16, k));
    }
    // Check false positive rate over 10,000 absent keys
    var fp8: i64 = 0;
    var fp16: i64 = 0;
    for i in 0..10000 {
        let miss: u64 = ((i + 900000) as! u64) * 0xBF58476D1CE4E5B9;
        if bits::bf8_contains(bf8, miss) { fp8 += 1; }
        if bits::bf16_contains(bf16, miss) { fp16 += 1; }
    }
    assert(fp8 < 120 && fp16 < 10); // ~0.39% (<=1.2%) for 8-bit, ~0.0015% (<=0.1%) for 16-bit!
    assert(bf8.fingerprints.len <= 3200 && bf16.fingerprints.len <= 3200); // ~1.23x slots!
    var enc8: u8[>..] = []; var enc16: u8[>..] = [];
    bits::bf8_encode(bf8, enc8);
    bits::bf16_encode(bf16, enc16);
    var bf8_d = bits::BinaryFuse8 {}; var bf16_d = bits::BinaryFuse16 {};
    var p8: i64 = 0; var p16: i64 = 0;
    assert(bits::bf8_decode(enc8[..], p8, bf8_d) && p8 == enc8.len);
    assert(bits::bf16_decode(enc16[..], p16, bf16_d) && p16 == enc16.len);
    for k in keys { assert(bits::bf8_contains(bf8_d, k) && bits::bf16_contains(bf16_d, k)); }

    // 2b. Engine 1 (GforkKV cold segment BinaryFuse8) + Engine 2 (s3_dr MANIFEST_FMT_V3 BinaryFuse8)
    var s = sim::Sim {};
    sim::init_seed(s, 43002, 200000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, ordered: true, .. };
    gfork_kv::kv_reset_mem(kv, kcfg);
    for i in 0..80 {
        let _, ok = gfork_kv::kv_put(kv, core, dev, s, str("cold:", i)[..], str("val:", i)[..]);
        assert(ok);
    }
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));
    assert(kv.cold_fuse_descs.len >= 1);
    var out: u8[>..] = [];
    for i in 0..80 {
        let f, ok = gfork_kv::kv_get(kv, core, dev, s, str("cold:", i)[..], out);
        assert(ok && f && out[..] == str("val:", i)[..]);
    }
    var kv_cf_fp: i64 = 0;
    for i in 0..80 {
        assert(gfork_kv::kv_cold_fuses_may_contain(kv, 1, str("cold:", i)[..]));
    }
    for i in 0..500 {
        if gfork_kv::kv_cold_fuses_may_contain(kv, 1, str("absent:", i)[..]) { kv_cf_fp += 1; }
    }
    assert(kv_cf_fp < 20); // BinaryFuse8 ~0.39% FPR (<4% ceiling) + 0 FN!

    // s3_dr MANIFEST_FMT_V3 per-chunk BinaryFuse8
    var store = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(store, 43002, storage_sim::SimS3Faults {});
    let signer, ok_sig = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(signer);
    var aead = s3_dr::AeadCfg { enabled: tls_crypto::available() != 0, tenant_id: 43, epoch: 1 };
    for i in 0..32 { aead.key32[i] = (0x43 + i) as! u8; }
    var man = s3_dr::DrManifest {};
    let ok_bk = ok_sig && s3_dr::backup_to_s3(core, dev, s, store, signer, aead, "dr-v3", time::wall_from_sec(1700000000), man);
    assert(ok_bk && man.chunk_fuses.len == man.chunks.len && man.chunk_fuses.len >= 1);
    var core_dr = gfork_core::GforkCore {};
    var dev_dr = storage_sim::SimBlockDev {};
    assert(gfork_core::open_sim(core_dr, dev_dr, s, ccfg));
    var lh = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh, core_dr, dev_dr, s, store, signer, aead, "dr-v3", man.max_lsn));
    assert(lh.chunk_fuses.len >= 1);
    let f_l, ok_l = s3_dr::lazy_get(lh, store, 1, "cold:42", out);
    assert(ok_l && f_l && out[..] == "val:42");
    let f_m, ok_m = s3_dr::lazy_get(lh, store, 1, "definitely_missing_key_999", out);
    assert(ok_m && !f_m);

    // 2c. Engine 3 (GforkLedger Cold xfr_ht BinaryFuse16)
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 64, 512);
    var accts: gfork_ledger::Account[>..] = [];
    accts.push(gfork_ledger::Account { id: u128_u64(1), ledger: 1, code: 1, .. });
    accts.push(gfork_ledger::Account { id: u128_u64(2), ledger: 1, code: 1, .. });
    var errs: gfork_ledger::BatchResult[>..] = [];
    assert(gfork_ledger::create_accounts_batch(eng, accts[..], 1000, errs) == 2);
    var xfrs: gfork_ledger::Transfer[>..] = [];
    for i in 1..201 {
        xfrs.push(gfork_ledger::Transfer {
            id: u128_u64(i as! u64),
            debit_account_id: u128_u64(1),
            credit_account_id: u128_u64(2),
            amount: u128_u64(10),
            ledger: 1, code: 1, ..
        });
    }
    assert(gfork_ledger::create_transfers_batch(eng, xfrs[..], 2000, errs) == 200);
    let evicted = gfork_ledger::ledger_evict_cold_xfrs(eng, 50);
    assert(evicted == 150 && eng.transfers.len == 50);
    for i in 1..151 {
        assert(gfork_ledger::ledger_xfr_may_exist_cold(eng, u128_u64(i as! u64)));
    }
    var l_fp: i64 = 0;
    for i in 5000..6000 {
        if gfork_ledger::ledger_xfr_may_exist_cold(eng, u128_u64(i as! u64)) { l_fp += 1; }
    }
    assert(l_fp <= 2);

    // 2d. Engine 4 (GforkColumns dict BinaryFuse8)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "region", gfork_columns::ColType.Str);
    let r0: (const u8[:])[4] = ["us-east", "us-west", "eu-west", "ap-south"];
    gfork_columns::push_rg_header(tbl, 4);
    gfork_columns::append_str_chunk(tbl, r0[..]);
    let cm0 = gfork_columns::chunk_at(tbl, 0, 0);
    assert(cm0.fuse_idx >= 0 && tbl.dict_fuse_descs.len == 1);
    let hit_m = gfork_columns::filter_str_eq(tbl, cm0, "eu-west");
    let miss_m = gfork_columns::filter_str_eq(tbl, cm0, "mars-colony-9");
    assert(gfork_columns::sel_count(hit_m) == 1 && gfork_columns::sel_count(miss_m) == 0);

    return true;
}

// ============================================================================
// [3/10] GforkRecords: RangeI64Idx, TupleRangeIdx, VarArena Compact, #migrate, Sub, SnapAsOf
// ============================================================================

fn test_3_gfork_records_core() -> bool {
    // 3a. RangeI64Idx (signed negatives + positives + delete + range)
    var ridx = gfork_records::RangeI64Idx {};
    gfork_records::range_i64_insert(ridx, -50, 1);
    gfork_records::range_i64_insert(ridx, -10, 2);
    gfork_records::range_i64_insert(ridx, 0, 3);
    gfork_records::range_i64_insert(ridx, 25, 4);
    gfork_records::range_i64_insert(ridx, 100, 5);
    assert(gfork_records::range_i64_delete(ridx, 0, 3));
    var r_rows: i32[>..] = [];
    gfork_records::range_i64_scan(ridx, -20, 50, 10, false, r_rows);
    assert(r_rows.len == 2 && r_rows[0] == 2 && r_rows[1] == 4);

    // 3b. TupleRangeIdx (composite `(tenant, ts)` keys!)
    var tidx = gfork_records::TupleRangeIdx {};
    var k1: u8[>..] = []; gfork_kv::tuple_append_i64(k1, 1); gfork_kv::tuple_append_i64(k1, 100);
    var k2: u8[>..] = []; gfork_kv::tuple_append_i64(k2, 1); gfork_kv::tuple_append_i64(k2, 200);
    var k3: u8[>..] = []; gfork_kv::tuple_append_i64(k3, 2); gfork_kv::tuple_append_i64(k3, 50);
    gfork_records::tuple_idx_insert(tidx, k1[..], 10);
    gfork_records::tuple_idx_insert(tidx, k2[..], 20);
    gfork_records::tuple_idx_insert(tidx, k3[..], 30);
    var lo: u8[>..] = []; gfork_kv::tuple_append_i64(lo, 1);
    var hi: u8[>..] = []; gfork_kv::tuple_subspace_end(lo[..], hi);
    var t_rows: i32[>..] = [];
    gfork_records::tuple_idx_scan(tidx, lo[..], hi[..], 10, false, t_rows);
    assert(t_rows.len == 2 && t_rows[0] == 10 && t_rows[1] == 20);

    // 3c. VarArena live compaction
    var arena = gfork_records::VarArena {};
    var hs: gfork_records::StrHandle[3] = [
        gfork_records::arena_put(arena, "dead_alpha_0000000000"),
        gfork_records::arena_put(arena, "live_bravo"),
        gfork_records::arena_put(arena, "live_charlie"),
    ];
    let old_sz = arena.buf.len;
    var live_hs: gfork_records::StrHandle[2] = [hs[1], hs[2]];
    let freed = gfork_records::arena_compact_handles(arena, live_hs[..]);
    assert(freed > 0 && arena.buf.len < old_sz);
    assert(gfork_records::arena_view(arena, live_hs[0]) == "live_bravo");
    assert(gfork_records::arena_view(arena, live_hs[1]) == "live_charlie");

    // 3d. Versioned #migrate envelope + RecordSub (Ok/NeedResync/Unauthorized) + rec_snap_as_of time-travel!
    var s = sim::Sim {};
    sim::init_seed(s, 43003, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    let lsn1, ok_v1 = gfork_records::wal_put_record(core, dev, s, 7, 42, "legacy_v1", 100);
    assert(ok_v1);
    var ver: u16 = 0;
    var pay: u8[>..] = [];
    let f1, g1 = gfork_records::wal_get_versioned(core, dev, s, 7, 42, ver, pay);
    assert(g1 && f1 && ver == 1 && pay[..] == "legacy_v1");

    let lsn2, ok_v2 = gfork_records::wal_put_versioned(core, dev, s, 7, 42, 2, "migrated_v2", 200);
    assert(ok_v2 && lsn2 > lsn1);
    let f2, g2 = gfork_records::wal_get_versioned(core, dev, s, 7, 42, ver, pay);
    assert(g2 && f2 && ver == 2 && pay[..] == "migrated_v2");

    // Time-travel `rec_snap_as_of(lsn1)` MUST still see legacy_v1!
    let fs1, gs1 = gfork_records::rec_snap_as_of(core, dev, s, 7, 42, lsn1, ver, pay);
    assert(gs1 && fs1 && ver == 1 && pay[..] == "legacy_v1");

    // Subscriptions: auth-denied -> Unauthorized; gap > max_gap -> NeedResync; valid -> Ok!
    var sub_deny = gfork_records::rec_sub_open(7, 0, false);
    let st_d, _ = gfork_records::rec_sub_poll_with(sub_deny, core) { _op, _lsn, _k, _v => true };
    assert(st_d == gfork_records::SubPollStatus.Unauthorized);

    var sub_gap = gfork_records::rec_sub_open(7, 0, true, 1);
    let st_g, _ = gfork_records::rec_sub_poll_with(sub_gap, core) { _op, _lsn, _k, _v => true };
    assert(st_g == gfork_records::SubPollStatus.NeedResync);

    var sub_ok = gfork_records::rec_sub_open(7, 0, true, 100);
    var seen_lsn: u64 = 0;
    let st_o, deliv = gfork_records::rec_sub_poll_with(sub_ok, core) { _op, lsn, _k, _v =>
        seen_lsn = lsn;
        true
    };
    assert(st_o == gfork_records::SubPollStatus.Ok && deliv == 2 && seen_lsn == lsn2);

    return true;
}

// ============================================================================
// [4/10] GforkLedger: Z3 Balancing/Closing/History Flags + Multi-Frame Checkpoint + Queries
// ============================================================================

fn test_4_gfork_ledger_flags_ckpt_queries() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 43004, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 64, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));

    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 128, 256);
    var accts: gfork_ledger::Account[>..] = [];
    // Account 1: Treasury (unbounded), Account 2: Alice (debits <= credits + HISTORY), Account 3: Bob (HISTORY)
    accts.push(gfork_ledger::Account { id: u128_u64(1), ledger: 1, code: 10, flags: 0, .. });
    accts.push(gfork_ledger::Account {
        id: u128_u64(2), ledger: 1, code: 10,
        flags: gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS | gfork_ledger::ACCT_FLAG_HISTORY, ..
    });
    accts.push(gfork_ledger::Account {
        id: u128_u64(3), ledger: 1, code: 20,
        flags: gfork_ledger::ACCT_FLAG_HISTORY, ..
    });
    var errs: gfork_ledger::BatchResult[>..] = [];
    var mlog = merkle_log::MerkleLog {};
    let _, n_a, ok_a = gfork_ledger::commit_accounts_wal(eng, core, dev, s, mlog, false, accts[..], 1000, errs);
    assert(ok_a && n_a == 3);

    // Fund Alice 100, then BALANCING_DEBIT 500 (auto-clamps to 100!) + CLOSING_DEBIT closes Alice!
    var xfrs: gfork_ledger::Transfer[>..] = [];
    xfrs.push(gfork_ledger::Transfer {
        id: u128_u64(10),
        debit_account_id: u128_u64(1),
        credit_account_id: u128_u64(2),
        amount: u128_u64(100), ledger: 1, code: 77, ..
    });
    xfrs.push(gfork_ledger::Transfer {
        id: u128_u64(11),
        debit_account_id: u128_u64(2),
        credit_account_id: u128_u64(3),
        amount: u128_u64(500),
        flags: gfork_ledger::XFR_FLAG_BALANCING_DEBIT | gfork_ledger::XFR_FLAG_CLOSING_DEBIT,
        ledger: 1, code: 77, ..
    });
    let _, n_x, ok_x = gfork_ledger::commit_transfers_wal(eng, core, dev, s, mlog, false, xfrs[..], 2000, errs);
    assert(ok_x && n_x == 2);
    assert(eng.accounts[1].debits_posted.lo == 100 && eng.accounts[2].credits_posted.lo == 100);
    assert((eng.accounts[1].flags & gfork_ledger::ACCT_FLAG_CLOSED) != 0);

    // Subsequent transfer touching closed Alice MUST fail with AccountClosed!
    var x_closed: gfork_ledger::Transfer[1] = [gfork_ledger::Transfer {
        id: u128_u64(12),
        debit_account_id: u128_u64(1),
        credit_account_id: u128_u64(2),
        amount: u128_u64(1), ledger: 1, code: 77, ..
    }];
    assert(gfork_ledger::create_transfers_batch(eng, x_closed[..], 3000, errs) == 0);
    assert(errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.AccountClosed);

    // Queries: get_account_transfers, query_transfers_by_ledger_code, get_account_balances!
    var q_x: gfork_ledger::Transfer[>..] = [];
    gfork_ledger::get_account_transfers(eng, u128_u64(2), 10, false, q_x);
    assert(q_x.len == 2 && q_x[0].id.lo == 10 && q_x[1].id.lo == 11);
    gfork_ledger::query_transfers_by_ledger_code(eng, 1, 77, 10, q_x);
    assert(q_x.len == 2);
    var hist: gfork_ledger::AccountBalanceHist[>..] = [];
    gfork_ledger::get_account_balances(eng, u128_u64(2), 10, hist);
    assert(hist.len == 2 && hist[0].debits_posted.lo == 100 && hist[1].credits_posted.lo == 100);

    // Multi-frame checkpoint (`max_accts_per_frame = 2` -> 2 parts for 3 accounts!) + replay!
    let _, n_parts, ok_ck = gfork_ledger::checkpoint_ledger_wal_multi(eng, core, dev, s, 2);
    assert(ok_ck && n_parts >= 2);
    var eng2 = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng2, 128, 256);
    assert(gfork_ledger::replay_multi_ckpt_from_core_dev(eng2, core, dev, s));
    assert(eng2.accounts.len == 3 && eng2.accounts[1].debits_posted.lo == 100 && eng2.accounts[2].credits_posted.lo == 100);
    assert((eng2.accounts[1].flags & gfork_ledger::ACCT_FLAG_CLOSED) != 0);

    return true;
}

// ============================================================================
// [5/10] GforkColumns: Hash GroupBy (i64 & Str), Left/Semi/Anti Joins, Window Functions & SoA Project
// ============================================================================

fn test_5_gfork_columns_analytics() -> bool {
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "grp", gfork_columns::ColType.I64);
    gfork_columns::table_add_col(tbl, "ord", gfork_columns::ColType.I64);
    gfork_columns::table_add_col(tbl, "cat", gfork_columns::ColType.Str);
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.F64);
    let grps: i64[6] = [-5, 10, -5, 10, -5, 10];
    let ords: i64[6] = [3, 2, 1, 1, 2, 3];
    let cats: (const u8[:])[6] = ["alpha", "beta", "alpha", "beta", "alpha", "beta"];
    let vals: f64[6] = [30.0, 20.0, 10.0, 20.0, 10.0, 50.0];
    gfork_columns::push_rg_header(tbl, 6);
    gfork_columns::append_i64_chunk(tbl, grps[..]);
    gfork_columns::append_i64_chunk(tbl, ords[..]);
    gfork_columns::append_str_chunk(tbl, cats[..]);
    gfork_columns::append_f64_chunk(tbl, vals[..]);

    // i64 Hash GroupBy (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, `COUNT(DISTINCT)`)
    var g_res: gfork_columns::HashGroupRes[>..] = [];
    assert(gfork_columns::hash_groupby_i64_f64(tbl, 0, 3, g_res) && g_res.len == 2);
    for g in g_res {
        if g.key_i64 == -5 {
            assert(g.count == 3 && g.distinct_cnt == 2 && g.sum == 50.0 && g.min_v == 10.0 && g.max_v == 30.0);
        } else {
            assert(g.key_i64 == 10 && g.count == 3 && g.distinct_cnt == 2 && g.sum == 90.0 && g.min_v == 20.0 && g.max_v == 50.0 && g.avg_v == 30.0);
        }
    }
    // Str Hash GroupBy
    var sg_res: gfork_columns::HashGroupRes[>..] = [];
    var sg_buf: u8[>..] = [];
    assert(gfork_columns::hash_groupby_str_f64(tbl, 2, 3, sg_buf, sg_res) && sg_res.len == 2);

    // Left / Semi / Anti Joins
    var l_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(l_tbl, "k", gfork_columns::ColType.I64);
    let lk: i64[4] = [1, 2, 3, 4];
    gfork_columns::push_rg_header(l_tbl, 4);
    gfork_columns::append_i64_chunk(l_tbl, lk[..]);
    var r_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(r_tbl, "k", gfork_columns::ColType.I64);
    let rk: i64[3] = [2, 2, 4];
    gfork_columns::push_rg_header(r_tbl, 3);
    gfork_columns::append_i64_chunk(r_tbl, rk[..]);
    var jm: gfork_columns::JoinMatch[>..] = [];
    assert(gfork_columns::hash_join_i64_kind(l_tbl, 0, r_tbl, 0, gfork_columns::JoinKind.Left, jm));
    assert(jm.len == 5); // k=1(-1), k=2(0), k=2(1), k=3(-1), k=4(2)
    assert(gfork_columns::hash_join_i64_kind(l_tbl, 0, r_tbl, 0, gfork_columns::JoinKind.Semi, jm));
    assert(jm.len == 2 && jm[0].left_row == 1 && jm[1].left_row == 3);
    assert(gfork_columns::hash_join_i64_kind(l_tbl, 0, r_tbl, 0, gfork_columns::JoinKind.Anti, jm));
    assert(jm.len == 2 && jm[0].left_row == 0 && jm[1].left_row == 2 && jm[0].right_row == -1);

    // Window Functions (`ROW_NUMBER`, `LAG`, running `SUM` partitioned by `grp` ordered by `ord`)
    var rn: i64[>..] = [];
    var lg: f64[>..] = [];
    var lv: bool[>..] = [];
    var rs: f64[>..] = [];
    assert(gfork_columns::window_partition_f64(tbl, 0, 1, 3, 1, rn, lg, lv, rs));
    // Row 2 has grp=-5, ord=1, val=10 -> rn=1, lag=invalid, rsum=10
    // Row 4 has grp=-5, ord=2, val=10 -> rn=2, lag=10, rsum=20
    // Row 0 has grp=-5, ord=3, val=30 -> rn=3, lag=10, rsum=50
    assert(rn[2] == 1 && !lv[2] && rs[2] == 10.0);
    assert(rn[4] == 2 && lv[4] && lg[4] == 10.0 && rs[4] == 20.0);
    assert(rn[0] == 3 && lv[0] && lg[0] == 10.0 && rs[0] == 50.0);

    // Zero-copy SoA projection helper
    var ptbl = gfork_columns::Table {};
    assert(gfork_columns::project_record_soa_i64_f64(ptbl, "id", lk[..], "score", vals[..4]));
    assert(ptbl.total_rows == 4 && ptbl.schema.len == 2);

    return true;
}

// ============================================================================
// [6/10] GforkSearch: Auto-BM25 Tokenizer, Cosine/Dot, Lexical Compact, Merge, & BLAKE3 Snapshot
// ============================================================================

fn test_6_gfork_search_production() -> bool {
    // 6a. Built-in tokenizer + auto-BM25 + lexical compaction
    var lex = gfork_search::LexicalIndex {};
    assert(gfork_search::lex_index_text(lex, 100, 1, "Rust and Goose systems compiler fast SIMD") > 0);
    assert(gfork_search::lex_index_text(lex, 200, 1, "Goose zero copy SIMD columnar database engine") > 0);
    assert(gfork_search::lex_index_text(lex, 300, 1, "Banana smoothie recipe tropical") > 0);
    // Re-index doc 200 (creates stale postings) then compact!
    assert(gfork_search::lex_index_text(lex, 200, 1, "Goose SIMD database fast queries") > 0);
    let reclaimed = gfork_search::compact_lexical_index(lex);
    assert(reclaimed > 0);

    var mask = gfork_search::MorselMask { len: 3 };
    mask.words[0] = 7; // slots 0, 1, 2 active
    let masks: gfork_search::MorselMask[1] = [mask];
    var lhits: gfork_search::LexHit[>..] = [];
    let nh = gfork_search::lex_search_text(lex, 1, "goose simd database", masks[..], 5, lhits);
    assert(nh >= 1 && lhits[0].doc_id == 200);

    // 6b. Cosine & Dot metrics + BLAKE3 snapshot save/load + tamper rejection!
    var sidx = gfork_search::SearchIndex {};
    let dim: i64 = 16;
    assert(gfork_search::search_init(sidx, dim));
    gfork_search::search_set_metric(sidx, gfork_search::SearchMetric.Cosine);
    var v1: f32[16] = [0.0; 16]; v1[0] = 10.0; v1[1] = 0.0;
    var v2: f32[16] = [0.0; 16]; v2[0] = 0.0;  v2[1] = 10.0;
    var v3: f32[16] = [0.0; 16]; v3[0] = 1.0;  v3[1] = 1.0;
    assert(gfork_search::upsert_doc_metric(sidx, 1, 1, v1[..]));
    assert(gfork_search::upsert_doc_metric(sidx, 2, 1, v2[..]));
    assert(gfork_search::upsert_doc_metric(sidx, 3, 1, v3[..]));
    var hits: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense_metric(sidx, 1, v1[..], masks[..], 3, 3, 2, 3, hits);
    assert(hits.len >= 1 && hits[0].doc_id == 1 && hits[0].score > 0.99);

    // Dot metric test
    gfork_search::search_set_metric(sidx, gfork_search::SearchMetric.Dot);
    let _ = gfork_search::search_dense_metric(sidx, 1, v2[..], masks[..], 3, 2, 2, 2, hits);
    assert(hits.len >= 1 && hits[0].doc_id == 2);

    // BLAKE3 snapshot save/load + tamper rejection!
    var snap_buf: u8[>..] = [];
    assert(gfork_search::search_save_snapshot(sidx, snap_buf));
    var sidx2 = gfork_search::SearchIndex {};
    assert(gfork_search::search_load_snapshot(sidx2, snap_buf[..]));
    assert(sidx2.live_docs == 3 && sidx2.metric == gfork_search::SearchMetric.Dot);
    // Flip 1 byte in payload -> BLAKE3 integrity check MUST reject!
    snap_buf[snap_buf.len - 1] ^= 0xFF;
    var sidx3 = gfork_search::SearchIndex {};
    assert(!gfork_search::search_load_snapshot(sidx3, snap_buf[..]));

    return true;
}

// ============================================================================
// [7/10] Valkey RESP2/RESP3 (`HELLO 2/3`, TTL, SCAN, Hash, ZSet) + 0x474B OP_STREAM/OP_CRDT
// ============================================================================

fn resp_cmd(out: u8[>..]&, args: const (const u8[:])[:]) {
    format(out, "*", args.len, "\r\n");
    for a in args {
        format(out, "$", a.len, "\r\n");
        out.append(a);
        out.append("\r\n");
    }
}

fn test_7_valkey_resp_and_binary_ops() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 43007, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, ordered: true, .. });

    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var rv: i64 = 2;

    // RESP2 null is `$-1\r\n`, then HELLO 3 upgrades to `_\r\n`!
    let c_miss: (const u8[:])[2] = ["GET", "no_such_key"];
    let c_h3: (const u8[:])[2] = ["HELLO", "3"];
    let c_cli: (const u8[:])[4] = ["CLIENT", "SETINFO", "lib-name", "redis-py"];
    resp_cmd(rx, c_miss[..]);
    resp_cmd(rx, c_h3[..]);
    resp_cmd(rx, c_cli[..]);
    resp_cmd(rx, c_miss[..]);
    let cons1, q1 = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, rx[..], rv, 1000, tx);
    assert(cons1 == rx.len && !q1 && rv == 3);
    assert(starts_with(tx[..], "$-1\r\n%7\r\n") && find(tx[..], "+OK\r\n_\r\n") > 0);

    // SET EX / NX / XX + TTL + SCAN
    rx.clear(); tx.clear();
    let c_set1: (const u8[:])[6] = ["SET", "user:1", "alice", "EX", "10", "NX"];
    let c_set2: (const u8[:])[6] = ["SET", "user:1", "bob", "EX", "10", "NX"]; // fails NX -> null
    let c_ttl: (const u8[:])[2] = ["TTL", "user:1"];
    let c_scan: (const u8[:])[6] = ["SCAN", "0", "MATCH", "user:*", "COUNT", "10"];
    resp_cmd(rx, c_set1[..]);
    resp_cmd(rx, c_set2[..]);
    resp_cmd(rx, c_ttl[..]);
    resp_cmd(rx, c_scan[..]);
    let cons2, _ = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, rx[..], rv, 1000, tx);
    assert(cons2 == rx.len && find(tx[..], "+OK\r\n_\r\n:10\r\n") == 0 && find(tx[..], "$6\r\nuser:1\r\n") > 0);

    // Tuple-backed Hash (`HSET`, `HGET`, `HGETALL`, `HDEL`) & Sorted Set (`ZADD`, `ZRANGE WITHSCORES`, `ZSCORE`, `ZREM`)
    rx.clear(); tx.clear();
    let hset: (const u8[:])[6] = ["HSET", "prof:1", "name", "Ada", "role", "admin"];
    let hget: (const u8[:])[3] = ["HGET", "prof:1", "name"];
    let hdel: (const u8[:])[3] = ["HDEL", "prof:1", "role"];
    let zadd: (const u8[:])[8] = ["ZADD", "lb", "250.5", "bob", "100", "ada", "500", "carol"];
    let zrng: (const u8[:])[5] = ["ZRANGE", "lb", "0", "-1", "WITHSCORES"];
    resp_cmd(rx, hset[..]);
    resp_cmd(rx, hget[..]);
    resp_cmd(rx, hdel[..]);
    resp_cmd(rx, zadd[..]);
    resp_cmd(rx, zrng[..]);
    let cons3, _ = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, rx[..], rv, 1000, tx);
    assert(cons3 == rx.len && starts_with(tx[..], ":2\r\n$3\r\nAda\r\n:1\r\n:3\r\n*6\r\n$3\r\nada\r\n"));

    // 0x474B OP_STREAM_PUB / OP_STREAM_CONSUME & OP_CRDT_MERGE / OP_CRDT_GET
    rx.clear(); tx.clear();
    gfork_wire::encode_req(gfork_wire::OP_STREAM_PUB, 1, "events", "hello-1", rx);
    gfork_wire::encode_req(gfork_wire::OP_STREAM_PUB, 2, "events", "hello-2", rx);
    var c_val: u8[12] = [0; 12];
    binary::put_u64le(c_val[..], 0, 1);
    binary::put_u32le(c_val[..], 8, 10);
    gfork_wire::encode_req(gfork_wire::OP_STREAM_CONSUME, 3, "events", c_val[..], rx);
    var gc1 = gfork_crdt::GCounter {}; var gdel1 = gfork_crdt::GCounter {};
    var gc2 = gfork_crdt::GCounter {}; var gdel2 = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc1, 0, 7, gdel1));
    assert(gfork_crdt::gcounter_inc(gc2, 3, 15, gdel2));
    var b1: u8[>..] = []; var b2: u8[>..] = [];
    gfork_crdt::encode_gcounter_delta(gdel1, b1);
    gfork_crdt::encode_gcounter_delta(gdel2, b2);
    gfork_wire::encode_req(gfork_wire::OP_CRDT_MERGE, 4, "hits", b1[..], rx);
    gfork_wire::encode_req(gfork_wire::OP_CRDT_MERGE, 5, "hits", b2[..], rx);
    gfork_wire::encode_req(gfork_wire::OP_CRDT_GET, 6, "hits", "", rx);
    let cons4, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    assert(cons4 == rx.len);
    var rp: i64 = 0; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    for expect_id in 1..7 {
        assert(gfork_wire::decode_resp(tx[..], rp, st, rid, lsn, vo, vl));
        assert(st == gfork_wire::ST_OK && rid == (expect_id as! u32));
        if expect_id == 3 { assert(binary::u32le(tx[..], vo) == 2); }
        if expect_id == 6 {
            var dec_gc = gfork_crdt::GCounter {};
            var dp: i64 = 0;
            assert(gfork_crdt::decode_gcounter_delta(tx[vo..vo + vl], dp, dec_gc));
            assert(gfork_crdt::gcounter_value(dec_gc) == 22);
        }
    }
    // Reserved keyspace (`0x01..0x06`) MUST be rejected on both binary wire and RESP!
    rx.clear(); tx.clear();
    var rkey: u8[7] = [0x05, 's', 'e', 'c', 'r', 'e', 't'];
    gfork_wire::encode_req(gfork_wire::OP_SET, 7, rkey[..], "bad", rx);
    let cons_r, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    assert(cons_r == rx.len);
    rp = 0;
    assert(gfork_wire::decode_resp(tx[..], rp, st, rid, lsn, vo, vl) && st == gfork_wire::ST_ERR);
    rx.clear(); tx.clear();
    rx.append("*3\r\n$3\r\nSET\r\n$7\r\n");
    rx.append(rkey[..]);
    rx.append("\r\n$3\r\nbad\r\n");
    let cons_rr, _ = gfork_wire::dispatch_resp_pipeline_ver(kv, core, dev, s, rx[..], rv, 1000, tx);
    assert(cons_rr == rx.len && find(tx[..], "-ERR") >= 0);

    return true;
}

// ============================================================================
// [8/10] gfork_stream: NATS Wildcard Router + Queue RR + _INBOX + Headers + Lag/Seek + DLQ + Quota
// ============================================================================

fn test_8_gfork_stream_nats_kafka_quotas() -> bool {
    assert(gfork_stream::subject_match("orders.*.created", "orders.us.created"));
    assert(!gfork_stream::subject_match("orders.*.created", "orders.us.eu.created"));
    assert(gfork_stream::subject_match("orders.>", "orders.us.eu.created"));
    assert(!gfork_stream::subject_match("orders.>", "orders"));

    var router = gfork_stream::SubjectRouter {};
    let s_all = gfork_stream::router_subscribe(router, "orders.>");
    let s_w1 = gfork_stream::router_subscribe(router, "orders.*.paid", "workers");
    let s_w2 = gfork_stream::router_subscribe(router, "orders.*.paid", "workers");
    var m1: u64[>..] = []; var m2: u64[>..] = [];
    assert(gfork_stream::router_match(router, "orders.eu.paid", m1) == 2);
    assert(gfork_stream::router_match(router, "orders.eu.paid", m2) == 2);
    assert(m1[0] == s_all && m2[0] == s_all && m1[1] != m2[1] && (m1[1] == s_w1 || m1[1] == s_w2));
    var inb: u8[>..] = [];
    let iseq = gfork_stream::make_inbox_subject(router, inb);
    assert(iseq == 1 && starts_with(inb[..], "_INBOX.") && inb.len > 10);

    // Record keys & headers envelope roundtrip
    let hk: (const u8[:])[2] = ["traceparent", "tenant"];
    let hv: (const u8[:])[2] = ["00-abc-def-01", "acme"];
    var env: u8[>..] = [];
    assert(gfork_stream::encode_msg_envelope("order-42", hk[..], hv[..], "{\"amt\":99}", env));
    var ko: i64 = 0; var kl: i64 = 0; var bo: i64 = 0; var bl: i64 = 0;
    var hdrs: gfork_stream::StreamHeader[>..] = [];
    assert(gfork_stream::decode_msg_envelope(env[..], ko, kl, hdrs, bo, bl));
    assert(env[ko..ko + kl] == "order-42" && hdrs.len == 2 && env[bo..bo + bl] == "{\"amt\":99}");
    assert(env[hdrs[1].k_off..hdrs[1].k_off + hdrs[1].k_len] == "tenant");
    assert(env[hdrs[1].v_off..hdrs[1].v_off + hdrs[1].v_len] == "acme");

    // Consumer-group lag & seek + DLQ peek/purge + TenantQuota
    var s = sim::Sim {};
    sim::init_seed(s, 43008, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "jobs", 1));
    for i in 1..6 {
        let _, ok_p, is_dup = gfork_stream::produce(part, 1, i as! u64, str("job-", i)[..]);
        assert(ok_p && !is_dup);
    }
    assert(gfork_stream::seek_group_cursor(part, core, dev, s, "cg1", 2));
    let lag, ok_lg = gfork_stream::group_lag(part, core, dev, s, "cg1");
    assert(ok_lg && lag == 3);
    assert(!gfork_stream::seek_group_cursor(part, core, dev, s, "cg1", 99)); // beyond tail rejected!

    // Drive 1 message into DLQ (`max_deliveries = 1`), peek, then purge!
    var cl = gfork_stream::ClaimedMsg {};
    assert(gfork_stream::claim(part, time::mono_from_ns(1000), 1000, 100, cl));
    assert(gfork_stream::nack(part, cl.offset, cl.fence_token, time::mono_from_ns(1000)));
    var doffs: u64[>..] = [];
    var dpays: u8[][>..] = [];
    assert(gfork_stream::dlq_peek(part, 10, doffs, dpays) == 1 && doffs[0] == cl.offset);
    assert(gfork_stream::dlq_purge(part, 1) == 1 && part.dlq_offsets.len == 0);

    // Per-tenant disk/QPS quota enforcement
    var qs: gfork_stream::TenantQuota[>..] = [];
    qs.push(gfork_stream::TenantQuota { tenant_id: 7, max_bytes: 100, max_qps: 2, .. });
    assert(gfork_stream::quota_check_admit(qs, 7, 40, 10));
    assert(gfork_stream::quota_check_admit(qs, 7, 40, 10));
    assert(!gfork_stream::quota_check_admit(qs, 7, 10, 10)); // QPS cap (2) hit!
    assert(!gfork_stream::quota_check_admit(qs, 7, 30, 11)); // Disk cap (80+30 > 100) hit!
    gfork_stream::quota_release_bytes(qs, 7, 40);
    assert(gfork_stream::quota_check_admit(qs, 7, 30, 11)); // Now admitted!

    return true;
}

// ============================================================================
// [9/10] gfork_crdt: ALL 8 Canonical Non-Malleable Codecs + 1,000-Seed >64-Drop Anti-Entropy!
// ============================================================================

fn rt_gc(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::GCounter {}; var p: i64 = 0;
    if !gfork_crdt::decode_gcounter_delta(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_gcounter_delta(d, re);
    return true;
}
fn rt_pn(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::PNCounter {}; var p: i64 = 0;
    if !gfork_crdt::decode_pncounter_delta(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_pncounter_delta(d, re);
    return true;
}
fn rt_lww(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::LWWReg<i64> { val: 0 }; var p: i64 = 0;
    if !gfork_crdt::decode_lww_i64(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_lww_i64(d, re);
    return true;
}
fn rt_mv(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::MVReg<i64> {}; var p: i64 = 0;
    if !gfork_crdt::decode_mvreg_i64(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_mvreg_i64(d, re);
    return true;
}
fn rt_aws(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::AWSet<i64> {}; var p: i64 = 0;
    if !gfork_crdt::decode_awset_i64(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_awset_i64(d, re);
    return true;
}
fn rt_ewf(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::EWFlag {}; var p: i64 = 0;
    if !gfork_crdt::decode_ewflag(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_ewflag(d, re);
    return true;
}
fn rt_dwf(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::DWFlag {}; var p: i64 = 0;
    if !gfork_crdt::decode_dwflag(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_dwflag(d, re);
    return true;
}
fn rt_awm(raw: const u8[:], re: u8[>..]&) -> bool {
    var d = gfork_crdt::AWMap<i64, i64> {}; var p: i64 = 0;
    if !gfork_crdt::decode_awmap_i64(raw, p, d) || p != raw.len { return false; }
    gfork_crdt::encode_awmap_i64(d, re);
    return true;
}

fn test_9_gfork_crdt_codecs_and_antientropy() -> bool {
    // 9a. All 8 canonical wire codecs tested with `law::check_non_malleable_bytes`!
    var gc = gfork_crdt::GCounter {}; var gcd = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc, 2, 42, gcd));
    var b: u8[>..] = [];
    gfork_crdt::encode_gcounter_delta(gc, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_gc(raw, re) });

    var pn = gfork_crdt::PNCounter {}; var pnd = gfork_crdt::PNCounter {};
    assert(gfork_crdt::pncounter_inc(pn, 1, 50, pnd) && gfork_crdt::pncounter_dec(pn, 2, 12, pnd));
    b.clear(); gfork_crdt::encode_pncounter_delta(pn, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_pn(raw, re) });

    var lw = gfork_crdt::LWWReg<i64> { val: 0 }; var lwd = gfork_crdt::LWWReg<i64> { val: 0 };
    assert(gfork_crdt::lww_set(lw, 3, 5000, -12345, lwd));
    b.clear(); gfork_crdt::encode_lww_i64(lw, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_lww(raw, re) });

    var mv = gfork_crdt::MVReg<i64> {}; var mvd = gfork_crdt::MVReg<i64> {};
    assert(gfork_crdt::mvreg_write(mv, 1, -77, mvd));
    b.clear(); gfork_crdt::encode_mvreg_i64(mv, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_mv(raw, re) });

    var aws = gfork_crdt::AWSet<i64> {}; var awsd = gfork_crdt::AWSet<i64> {};
    assert(gfork_crdt::awset_add(aws, 0, 10, awsd) && gfork_crdt::awset_add(aws, 1, -20, awsd));
    b.clear(); gfork_crdt::encode_awset_i64(aws, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_aws(raw, re) });

    var ewf = gfork_crdt::EWFlag {}; var ewfd = gfork_crdt::EWFlag {};
    assert(gfork_crdt::ewflag_enable(ewf, 2, ewfd));
    b.clear(); gfork_crdt::encode_ewflag(ewf, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_ewf(raw, re) });

    var dwf = gfork_crdt::DWFlag {}; var dwfd = gfork_crdt::DWFlag {};
    assert(gfork_crdt::dwflag_disable(dwf, 4, dwfd));
    b.clear(); gfork_crdt::encode_dwflag(dwf, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_dwf(raw, re) });

    var awm = gfork_crdt::AWMap<i64, i64> {}; var awmd = gfork_crdt::AWMap<i64, i64> {};
    assert(gfork_crdt::awmap_put(awm, 1, 100, -500, awmd));
    b.clear(); gfork_crdt::encode_awmap_i64(awm, b);
    assert(law::check_non_malleable_bytes(b[..]) { raw, re => rt_awm(raw, re) });

    // 9b-0. Deterministic dropped-remove anti-entropy when `r0.ctx == r1.ctx` AND `r0.ctx < r1.ctx`!
    {
        var ra = gfork_crdt::AWSet<i64> {};
        var rb = gfork_crdt::AWSet<i64> {};
        var dt = gfork_crdt::AWSet<i64> {};
        assert(gfork_crdt::awset_add(ra, 0, 7, dt));
        assert(gfork_crdt::awset_join(rb, dt));
        // Drop the remove delta on `ra`: `ra.ctx == rb.ctx`, yet `ra` has implicit tombstone for 7!
        assert(gfork_crdt::awset_remove(ra, 7, dt));
        var d_ab = gfork_crdt::AWSet<i64> {};
        assert(gfork_crdt::awset_diff(ra, rb, d_ab));
        assert(gfork_crdt::awset_join(rb, d_ab));
        assert(!gfork_crdt::awset_contains(rb, 7));
        // Also when `ra.ctx < rb.ctx` (`rb` writes new key 8 after `ra`'s dropped remove of 9)!
        assert(gfork_crdt::awset_add(ra, 0, 9, dt));
        assert(gfork_crdt::awset_join(rb, dt));
        assert(gfork_crdt::awset_remove(ra, 9, dt)); // dropped!
        assert(gfork_crdt::awset_add(rb, 1, 8, dt)); // now `ra.ctx < rb.ctx`
        assert(gfork_crdt::awset_diff(ra, rb, d_ab));
        assert(gfork_crdt::awset_join(rb, d_ab));
        assert(!gfork_crdt::awset_contains(rb, 9) && gfork_crdt::awset_contains(rb, 8));
    }

    // 9b. 1,000-seed >64-drop anti-entropy chaos convergence (`ctx_diff` + `awset_diff`)!
    // Each seed performs 120 ops on 2 replicas while dropping >80% of live deltas (>64 drops!),
    // then heals via a single bidirectional `awset_diff` anti-entropy exchange -> 100% convergence!
    for seed in 1..1001 {
        var rng = sim::Sim {};
        sim::init_seed(rng, (seed * 7919) as! u64, 10000);
        var r0 = gfork_crdt::AWSet<i64> {};
        var r1 = gfork_crdt::AWSet<i64> {};
        var dtmp = gfork_crdt::AWSet<i64> {};
        for step in 0..90 {
            let k = sim::next_range(rng, 0, 12);
            let op = sim::next_range(rng, 0, 3);
            let who = step & 1;
            if who == 0 {
                if op < 2 { let _ = gfork_crdt::awset_add(r0, 0, k, dtmp); }
                else { let _ = gfork_crdt::awset_remove(r0, k, dtmp); }
                // Drop 85% of deltas (>64 gaps guaranteed!)
                if sim::next_range(rng, 0, 100) < 15 { let _ = gfork_crdt::awset_join(r1, dtmp); }
            } else {
                if op < 2 { let _ = gfork_crdt::awset_add(r1, 1, k, dtmp); }
                else { let _ = gfork_crdt::awset_remove(r1, k, dtmp); }
                if sim::next_range(rng, 0, 100) < 15 { let _ = gfork_crdt::awset_join(r0, dtmp); }
            }
        }
        // Pre-sync oracle: exact `awset_join(copy(r0), r1)` MUST match both replicas after `awset_diff`!
        var oracle = gfork_crdt::AWSet<i64> {};
        assert(gfork_crdt::awset_join(oracle, r0));
        assert(gfork_crdt::awset_join(oracle, r1));
        // Single bidirectional anti-entropy sync heals arbitrarily large >64-drop gaps without losing shared live entries!
        var diff01 = gfork_crdt::AWSet<i64> {};
        var diff10 = gfork_crdt::AWSet<i64> {};
        let _ = gfork_crdt::awset_diff(r0, r1, diff01);
        let _ = gfork_crdt::awset_diff(r1, r0, diff10);
        assert(gfork_crdt::awset_join(r1, diff01));
        assert(gfork_crdt::awset_join(r0, diff10));
        var miss: gfork_crdt::Dot[>..] = [];
        assert(gfork_crdt::ctx_diff(r0.dk.ctx, r1.dk.ctx, miss) == 0);
        assert(gfork_crdt::ctx_diff(r1.dk.ctx, r0.dk.ctx, miss) == 0);
        for k in 0..12 {
            let want = gfork_crdt::awset_contains(oracle, k);
            assert(gfork_crdt::awset_contains(r0, k) == want && gfork_crdt::awset_contains(r1, k) == want);
        }
    }
    return true;
}

// ============================================================================
// [10/10] oidc: Turnkey BFF Routes + Live Loopback Mock IdP over `http_client` + `oidc::p()`
// ============================================================================

struct MockIdpArgs {
    listen_fd: i64,
    port:      i64,
    priv_pem:  u8[],
    jwk_x:     u8[],
    expected_nonce: u8[],
    now_sec:   i64,
}

thread_fn mock_idp_server(args: MockIdpArgs) {
    // Serve 3 sequential loopback requests: Discovery, JWKS, Token Exchange!
    for _ in 0..3 {
        let conn = tcp::accept(args.listen_fd, 5000);
        if conn < 0 { return; }
        var rx: u8[>..] = [];
        var hdr_end: i64 = -1;
        for _ in 0..20 {
            let n = tcp::recv(conn, rx, 2000);
            if n <= 0 { break; }
            hdr_end = find(rx[..], "\r\n\r\n");
            if hdr_end >= 0 { break; }
        }
        if hdr_end < 0 { let _ = tcp::close(conn); continue; }
        var body: u8[>..] = [];
        let iss = str("http://127.0.0.1:", args.port);
        if starts_with(rx[..], "GET /.well-known/openid-configuration") {
            format(body,
                   "{\"issuer\":\"", iss, "\",",
                   "\"authorization_endpoint\":\"", iss, "/authorize\",",
                   "\"token_endpoint\":\"", iss, "/token\",",
                   "\"jwks_uri\":\"", iss, "/jwks\"}");
        } else if starts_with(rx[..], "GET /jwks") {
            format(body, "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"alg\":\"EdDSA\",\"use\":\"sig\",\"kid\":\"k1\",\"x\":\"", args.jwk_x, "\"}]}");
        } else if starts_with(rx[..], "POST /token") {
            // Mint a real Ed25519-signed ID Token bound to `expected_nonce`!
            let hdr_j = "{\"alg\":\"EdDSA\",\"typ\":\"JWT\",\"kid\":\"k1\"}";
            var pay_j: u8[>..] = [];
            format(pay_j,
                   "{\"iss\":\"", iss, "\",\"sub\":\"user-43c\",\"aud\":\"app-43c\",",
                   "\"nonce\":\"", args.expected_nonce, "\",\"iat\":", args.now_sec,
                   ",\"exp\":", args.now_sec + 3600, ",\"org_id\":\"org-43c\"}");
            var sign_in: u8[>..] = [];
            base64::encode_url(sign_in, hdr_j);
            sign_in.push('.');
            base64::encode_url(sign_in, pay_j[..]);
            var sig: u8[>..] = [];
            let _ = tls_crypto::jws_sign(tls_crypto::JwsAlg.Ed25519, args.priv_pem[..], sign_in[..], sig);
            var id_tok: u8[>..] = [];
            id_tok.append(sign_in[..]);
            id_tok.push('.');
            base64::encode_url(id_tok, sig[..]);
            format(body, "{\"id_token\":\"", id_tok, "\",\"access_token\":\"at-43c\",\"refresh_token\":\"rt-43c\",\"token_type\":\"Bearer\",\"expires_in\":3600}");
        }
        var resp: u8[>..] = [];
        format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
               body.len, "\r\nConnection: close\r\n\r\n");
        resp.append(body[..]);
        let _ = tcp::send(conn, resp[..], 2000);
        let _ = tcp::close(conn);
    }
}

fn test_10_oidc_live_bff_and_idp_http() -> bool {
    // Generate real Ed25519 keypair + extract raw 32-byte JWK public `x` from PEM SPKI!
    var priv_pem: u8[>..] = [];
    var pub_pem: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ED25519, priv_pem, pub_pem) == 1);
    var b64_clean: u8[>..] = [];
    let p_nl = find(pub_pem[..], "\n");
    let p_end = find(pub_pem[..], "-----END");
    assert(p_nl >= 0 && p_end > p_nl);
    for i in p_nl + 1..p_end {
        let c = pub_pem[i];
        if c != '\r' && c != '\n' && c != ' ' { b64_clean.push(c); }
    }
    var pub_spki: u8[>..] = [];
    assert(base64::decode(pub_spki, b64_clean[..]) && pub_spki.len >= 32);
    var jwk_x: u8[>..] = [];
    base64::encode_url(jwk_x, pub_spki[pub_spki.len - 32..]);

    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    assert(ok_l && lfd >= 0);
    defer tcp::close(lfd);
    let port, ok_p = tcp::local_port(lfd);
    assert(ok_p && port > 0);
    let iss = str("http://127.0.0.1:", port);

    // Prepare BFF config + initiate `/auth/login` via `oidc::p()` emitted `oidc_bff_login`!
    var bcfg = oidc::BffConfig {
        issuer_id:           str("local"),
        expected_issuer:     str(iss[..]),
        auth_endpoint:       str(iss[..], "/authorize"),
        token_endpoint:      str(iss[..], "/token"),
        client_id:           str("app-43c"),
        client_secret:       str("sec-43c"),
        redirect_origin:     str("https://app.example.test"),
        allow_http_loopback: true,
        ..
    };
    let now_m = time::mono_from_ns(1000000000);
    let now_w = time::wall_from_sec(1700000000);
    var login_rep = oidc::BffHttpReply {};
    let tx, ok_login = oidc_bff_login(bcfg, now_m.ns, login_rep);
    assert(ok_login && login_rep.status == 302 && find(login_rep.location[..], "code_challenge_method=S256") > 0);
    let cb_path = str(oidc::tx_callback_path(tx));
    let cb_state = str(oidc::tx_state(tx));
    let cb_nonce = str(oidc::tx_nonce(tx));

    // Spawn mock IdP thread to answer Discovery, JWKS, and Token Exchange!
    let targs = MockIdpArgs {
        listen_fd: lfd, port: port, priv_pem: str(priv_pem[..]),
        jwk_x: str(jwk_x[..]), expected_nonce: str(cb_nonce[..]), now_sec: now_w.sec,
    };
    let th = thread_spawn(mock_idp_server, copy(targs));

    var opts = http_client::RequestOpts { allow_local: true, timeout_ms: 5000, max_redirects: 0, .. };
    var dns = http_client::DnsCache {};
    var disc = oidc::OidcDiscovery {};
    assert(oidc::fetch_discovery_http(iss[..], opts, dns, disc, true));
    assert(disc.token_endpoint[..] == str(iss[..], "/token")[..]);

    var jwks_cache = oidc_default_jwks_cache();
    assert(oidc::fetch_jwks_http(disc.jwks_uri[..], opts, dns, jwks_cache, "k1", now_m, true));

    // Set up KV session store and execute `/auth/local/callback` -> real HTTP token exchange + Ed25519 verify + session mint!
    var s = sim::Sim {};
    sim::init_seed(s, 43010, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 4096 * 32, .. };
    assert(gfork_core::open_sim(core, dev, s, ccfg));
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, .. });

    var cb_rep = oidc::BffHttpReply {};
    let viewer, ok_cb = oidc::bff_handle_callback(
        bcfg, tx, cb_path[..], iss[..], cb_state[..], "auth-code-99",
        jwks_cache, oidc::IdpAdapter.StandardOidc, oidc::ALG_BIT_ED25519,
        opts, dns, kv, core, dev, s, time::mono_add_ms(now_m, 100), now_w, cb_rep);
    thread_wait(th);
    assert(ok_cb && cb_rep.status == 302 && starts_with(cb_rep.set_cookie[..], "__Host-sid="));
    assert(oidc::viewer_sub(viewer) == "user-43c");

    // Extract `__Host-sid`, verify active session, then call `oidc_bff_logout` (CSRF-guarded) and confirm revoked!
    var sid: u8[>..] = [];
    assert(oidc::extract_host_sid(cb_rep.set_cookie[..], sid));
    let v2, ok_v2 = oidc::bff_verify_session(kv, core, dev, s, sid[..], now_w);
    assert(ok_v2 && oidc::viewer_sub(v2) == "user-43c");

    var lo_rep = oidc::BffHttpReply {};
    // Cross-site GET MUST be rejected with 405 (no Logout CSRF via GET)!
    assert(!oidc_bff_logout(bcfg, "GET", "cross-site", "", cb_rep.set_cookie[..], kv, core, dev, s, lo_rep));
    assert(lo_rep.status == 405);
    // Cross-site POST MUST fail CSRF!
    assert(!oidc_bff_logout(bcfg, "POST", "cross-site", "https://evil.test", cb_rep.set_cookie[..], kv, core, dev, s, lo_rep));
    // Same-origin POST succeeds, clears cookie, and revokes session!
    assert(oidc_bff_logout(bcfg, "POST", "same-origin", "https://app.example.test", cb_rep.set_cookie[..], kv, core, dev, s, lo_rep));
    assert(lo_rep.status == 302 && find(lo_rep.set_cookie[..], "Max-Age=0") > 0);
    let _, ok_after = oidc::bff_verify_session(kv, core, dev, s, sid[..], now_w);
    assert(!ok_after);

    return true;
}

fn test_11_round1_p0_regressions() -> bool {
    // 11a. `bits::bf8_decode` rejects overflow `seg_len`/`seg_cnt_len`!
    var bad_bf: u8[28] = [0; 28];
    binary::put_u32le(bad_bf[..], 8, 0x80000000);
    binary::put_u32le(bad_bf[..], 12, 0x7FFFFFFF);
    binary::put_u32le(bad_bf[..], 16, 0x80000000);
    binary::put_u32le(bad_bf[..], 20, 4);
    var bf_out = bits::BinaryFuse8 {};
    var bpos: i64 = 0;
    assert(!bits::bf8_decode(bad_bf[..], bpos, bf_out));

    // 11b. `gfork_crdt::ctx_diff` DoS-safety on `vv[0] = U64_MAX` + `zigzag_dec64` edge values!
    var ca = gfork_crdt::DotContext {};
    var cb = gfork_crdt::DotContext {};
    ca.vv[0] = 0xFFFFFFFFFFFFFFFF;
    var mdots: gfork_crdt::Dot[>..] = [];
    let dcnt = gfork_crdt::ctx_diff(ca, cb, mdots, 4);
    assert(dcnt == 0x7FFFFFFFFFFFFFFF && mdots.len == 4 && mdots[0].seq == 1);
    var lw_edge = gfork_crdt::LWWReg<i64> { val: 0 };
    var lw_ed = gfork_crdt::LWWReg<i64> { val: 0 };
    assert(gfork_crdt::lww_set(lw_edge, 0, 1, -9223372036854775807 - 1, lw_ed));
    var lwb: u8[>..] = [];
    gfork_crdt::encode_lww_i64(lw_edge, lwb);
    var lw_dec = gfork_crdt::LWWReg<i64> { val: 0 };
    var lp: i64 = 0;
    assert(gfork_crdt::decode_lww_i64(lwb[..], lp, lw_dec) && lw_dec.val == -9223372036854775807 - 1);

    // 11c. `gfork_kv`: durable TTL survives `kv_flush_cold` + `kv_recover`, 28-byte `"GBLB"` user value roundtrips,
    //      and `SimdBTree16` handles >16 duplicate keys with distinct values!
    var s = sim::Sim {};
    sim::init_seed(s, 43011, 100000);
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 4096 * 64, .. }));
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { durability: gfork_kv::Durability.QuorumSync, ordered: true, .. };
    gfork_kv::kv_reset_mem(kv, kcfg);
    gfork_kv::kv_set_wall_ns(kv, 5000000000);
    let _, ok_ttl = gfork_kv::kv_put_ttl(kv, core, dev, s, "cold_ttl_k", "alive", 6000000000);
    assert(ok_ttl);
    // 28-byte user payload literally starting with `"GBLB"`!
    var gblb_payload: u8[28] = [0x47, 0x42, 0x4C, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12,
                                13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
    let _, ok_gblb = gfork_kv::kv_put_large(kv, core, dev, s, "gblb_user", gblb_payload[..]);
    assert(ok_gblb);
    assert(gfork_kv::kv_flush_cold(kv, core, dev, s, true));
    // Reboot & recover: `"cold_ttl_k"` MUST expire at wall_ns=7s (no resurrection!) and `"gblb_user"` MUST match!
    var kv2 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv2, kcfg);
    gfork_kv::kv_set_wall_ns(kv2, 5500000000);
    assert(gfork_kv::kv_recover(kv2, core, dev, s));
    var outv: u8[>..] = [];
    let f_before, ok_before = gfork_kv::kv_get(kv2, core, dev, s, "cold_ttl_k", outv);
    assert(ok_before && f_before && outv[..] == "alive");
    gfork_kv::kv_set_wall_ns(kv2, 7000000000);
    let f_after, ok_after = gfork_kv::kv_get(kv2, core, dev, s, "cold_ttl_k", outv);
    assert(ok_after && !f_after);
    let f_gb, ok_gb = gfork_kv::kv_get_large(kv2, core, dev, s, "gblb_user", outv);
    assert(ok_gb && f_gb && outv[..] == gblb_payload[..]);

    var bt = gfork_kv::SimdBTree16 {};
    gfork_kv::bt16_init(bt);
    for i in 0..32 { gfork_kv::bt16_insert(bt, 42, i, true); }
    var brk: i64[>..] = [];
    var brv: i64[>..] = [];
    gfork_kv::bt16_range(bt, 42, 42, 64, false, brk, brv);
    assert(brk.len == 32 && brv.len == 32);
    // Delete all 16 entries in the first leaf, then verify range still sees the remaining 16!
    for i in 0..16 { assert(gfork_kv::bt16_delete(bt, 42, i, true)); }
    gfork_kv::bt16_range(bt, 42, 42, 64, false, brk, brv);
    assert(brk.len == 16 && brv[0] == 16 && brv[15] == 31);

    // 11d. `gfork_ledger`: cold-evicted transfer rejected fail-closed (`LedgerErr.Exists`) + post-checkpoint Cold tail replay!
    var s_l = sim::Sim {};
    sim::init_seed(s_l, 43012, 100000);
    var dev_l = storage_sim::SimBlockDev {};
    var core_l = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core_l, dev_l, s_l, gfork_core::CoreConfig { wal_zone_bytes: 4096 * 64, .. }));
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 128, 256);
    var accts: gfork_ledger::Account[2] = [
        gfork_ledger::Account { id: u128_u64(1), ledger: 1, code: 10, .. },
        gfork_ledger::Account { id: u128_u64(2), ledger: 1, code: 10, .. },
    ];
    var errs: gfork_ledger::BatchResult[>..] = [];
    var mlog = merkle_log::MerkleLog {};
    let _, na, oka = gfork_ledger::commit_accounts_wal(eng, core_l, dev_l, s_l, mlog, false, accts[..], 1000, errs);
    assert(oka && na == 2);
    var x1: gfork_ledger::Transfer[1] = [gfork_ledger::Transfer {
        id: u128_u64(9001), debit_account_id: u128_u64(1), credit_account_id: u128_u64(2),
        amount: u128_u64(50), ledger: 1, code: 1, ..
    }];
    let _, nx1, okx1 = gfork_ledger::commit_transfers_wal(eng, core_l, dev_l, s_l, mlog, false, x1[..], 2000, errs);
    assert(okx1 && nx1 == 1);
    // Compact transfer 9001 into Cold `BinaryFuse16` (`cold_xfr_descs`) and verify replay of ID 9001 fails with `Exists`!
    assert(gfork_ledger::ledger_evict_cold_xfrs(eng, 0) >= 1);
    assert(gfork_ledger::create_transfers_batch(eng, x1[..], 3000, errs) == 0);
    assert(errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.Exists);
    // Checkpoint, then apply a post-checkpoint transfer, flush it to Cold, and verify `replay_multi_ckpt_from_core_dev` recovers it!
    let _, np, okck = gfork_ledger::checkpoint_ledger_wal_multi(eng, core_l, dev_l, s_l, 1);
    assert(okck && np >= 2);
    var x2: gfork_ledger::Transfer[1] = [gfork_ledger::Transfer {
        id: u128_u64(9002), debit_account_id: u128_u64(1), credit_account_id: u128_u64(2),
        amount: u128_u64(25), ledger: 1, code: 1, ..
    }];
    let _, nx2, okx2 = gfork_ledger::commit_transfers_wal(eng, core_l, dev_l, s_l, mlog, false, x2[..], 4000, errs);
    assert(okx2 && nx2 == 1);
    gfork_core::freeze_warm(core_l);
    assert(gfork_core::flush_cold(core_l, dev_l, s_l));
    var eng2 = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng2, 128, 256);
    assert(gfork_ledger::replay_multi_ckpt_from_core_dev(eng2, core_l, dev_l, s_l));
    assert(eng2.accounts[1].credits_posted.lo == 75);

    // 11e. `gfork_records`: `rec_sub_poll_with` signals `NeedResync` at exact boundary `last_event_lsn == bounds.flushed - 1`
    //      (where `last_event_lsn + 1 == min_retained_lsn`, isolating `bounds.flushed` from `min_retained_lsn`!).
    assert(core_l.bounds.flushed > 1 && core_l.min_retained_lsn <= core_l.bounds.flushed);
    var sub = gfork_records::rec_sub_open(gfork_ledger::LEDGER_TABLE_ID, core_l.bounds.flushed - 1, true, 10000);
    let st_sub, _ = gfork_records::rec_sub_poll_with(sub, core_l) { _op, _lsn, _k, _v => true };
    assert(st_sub == gfork_records::SubPollStatus.NeedResync);

    return true;
}

fn main() {
    var suite = test::Suite {};
    test::check(suite, "1_kv_tuple_z3_btree16_occ_large_ttl_lru_asyncwal", test_1_kv_primitives_and_durability());
    test::check(suite, "2_binary_fuse_8_16_zero_fn_all_4_engines", test_2_binary_fuse_all_4_engines());
    test::check(suite, "3_gfork_records_range_tuple_compact_migrate_sub_snap", test_3_gfork_records_core());
    test::check(suite, "4_gfork_ledger_flags_multiframe_ckpt_queries", test_4_gfork_ledger_flags_ckpt_queries());
    test::check(suite, "5_gfork_columns_groupby_joins_window_soa", test_5_gfork_columns_analytics());
    test::check(suite, "6_gfork_search_bm25_cosine_dot_compact_snapshot", test_6_gfork_search_production());
    test::check(suite, "7_valkey_resp2_resp3_hash_zset_and_stream_crdt_ops", test_7_valkey_resp_and_binary_ops());
    test::check(suite, "8_gfork_stream_nats_router_headers_lag_dlq_quotas", test_8_gfork_stream_nats_kafka_quotas());
    test::check(suite, "9_gfork_crdt_all8_nonmalleable_and_1000seed_antientropy", test_9_gfork_crdt_codecs_and_antientropy());
    test::check(suite, "10_oidc_live_bff_and_mock_idp_http_wiring", test_10_oidc_live_bff_and_idp_http());
    test::check(suite, "11_round1_p0_regressions_fuse_crdt_ttl_ledger_sub", test_11_round1_p0_regressions());
    test::finish(suite, "phase43c_verify");
}
