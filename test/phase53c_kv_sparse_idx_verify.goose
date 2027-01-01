// `53C-KV-SPARSE-IDX` Verification:
// 1. Default `skip_nulls = true` omits explicit `JSONB_NULL` from `_idx/` (20x index-key & WAL reduction)
// 2. 5% unblock `skip_nulls = false` indexes explicit `JSONB_NULL` + `kv_doc_index_audit` reports exact waste
// 3. All update transitions (`non-null -> null`, `null -> non-null`, `null -> null` zero-tombstone,
//    legacy `skip_nulls=false` null -> updated with `skip_nulls=true` stale-null cleanup!)
// 4. Atomic `kv_doc_del_indexed` (non-null, sparse-null, legacy-null, and non-existent doc)
// 5. Paginated `kv_doc_index_audit` across >256 keys + fail-closed invalid args
import std, sim, storage_sim, json, gfork_core, gfork_kv;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn main() {
    var s1 = sim::Sim {}; sim::init_seed(s1, 5301, 200000);
    var dev1 = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 2097152, wal_zone_bytes: 524288, .. };
    var core1 = gfork_core::GforkCore {};
    check(gfork_core::open_sim(core1, dev1, s1, cfg, storage_sim::FaultConfig {}), "open_sim 1");
    var kv1 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv1, gfork_kv::KvConfig { ordered: true, .. });

    var s2 = sim::Sim {}; sim::init_seed(s2, 5301, 200000);
    var dev2 = storage_sim::SimBlockDev {};
    var core2 = gfork_core::GforkCore {};
    check(gfork_core::open_sim(core2, dev2, s2, cfg, storage_sim::FaultConfig {}), "open_sim 2");
    var kv2 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv2, gfork_kv::KvConfig { ordered: true, .. });

    let inames: (const u8[:])[1] = ["email"];
    let ipaths: (const u8[:])[1] = ["email"];
    var doc_null: u8[>..] = [];
    check(json::jsonb_encode("{\"email\":null,\"active\":true}", doc_null), "encode null doc");
    var doc_val: u8[>..] = [];

    // 1. 100 sparse docs (95 explicit null, 5 non-null): default `skip_nulls=true` vs `skip_nulls=false`
    for i in 0..100 {
        let pk = str("u", 1000 + i);
        if i < 5 {
            doc_val.clear();
            check(json::jsonb_encode(str("{\"email\":\"u", i, "@g.io\",\"active\":true}")[..], doc_val), "encode val");
            let _, ok1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", pk[..], doc_val[..], inames[..], ipaths[..]);
            let _, ok2 = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "users", pk[..], doc_val[..], inames[..], ipaths[..], false);
            check(ok1 && ok2, "put non-null");
        } else {
            let _, ok1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", pk[..], doc_null[..], inames[..], ipaths[..]);
            let _, ok2 = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "users", pk[..], doc_null[..], inames[..], ipaths[..], false);
            check(ok1 && ok2, "put null");
        }
    }

    let a_sparse, ok_as = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "email");
    let a_dense,  ok_ad = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "users", "email");
    check(ok_as && a_sparse.total_keys == 5 && a_sparse.null_keys == 0 && a_sparse.est_waste_bytes == 0,
          "sparse default skips 95 nulls (5 total, 0 null, 0 waste)");
    // Exact byte check: `_idx/users/email/\0u1005` (23B) + `u1005` (5B) + 32B overhead = 60B * 95 = 5700B!
    check(ok_ad && a_dense.total_keys == 100 && a_dense.null_keys == 95 && a_dense.est_waste_bytes == 5700,
          "skip_nulls=false indexes 95 nulls & audit reports exact 5700B waste");
    check(kv1.global_lsn == 105 && kv2.global_lsn == 200 && core1.wal_archive.len < core2.wal_archive.len,
          "sparse default cuts WAL records (105 vs 200) & WAL frame bytes");

    var spks: u8[][>..] = [];
    var skeys: u8[][>..] = [];
    check(gfork_kv::kv_doc_scan_index(kv1, core1, dev1, s1, "users", "email", "", 200, spks, skeys), "scan sparse");
    check(spks.len == 5, "scan sparse sees only 5 non-null docs");

    // 2. Update transitions on kv1 (`skip_nulls=true`):
    //    2a. non-null -> null removes old non-null index entry and writes NO null index entry!
    let _, ok_u1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1000", doc_null[..], inames[..], ipaths[..]);
    check(ok_u1, "update non-null -> null");
    let a_u1, ok_au1 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "email");
    check(ok_au1 && a_u1.total_keys == 4 && a_u1.null_keys == 0, "non-null -> null removed old entry & skipped null");

    //    2b. null -> null (already sparse): must NOT write spurious WAL tombstone (LSN delta == 1 for `_doc/` only!)
    let lsn_before = kv1.global_lsn;
    let _, ok_u2 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1000", doc_null[..], inames[..], ipaths[..]);
    check(ok_u2 && kv1.global_lsn == lsn_before + 1, "null -> null sparse writes 1 op (_doc only), 0 spurious tombstones");

    //    2c. null -> non-null adds new index entry!
    doc_val.clear();
    check(json::jsonb_encode("{\"email\":\"back@g.io\"}", doc_val), "encode back");
    let _, ok_u3 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1000", doc_val[..], inames[..], ipaths[..]);
    check(ok_u3, "update null -> non-null");
    let a_u3, ok_au3 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "email");
    check(ok_au3 && a_u3.total_keys == 5 && a_u3.null_keys == 0, "null -> non-null restored 5 indexed keys");

    // 3. Legacy `skip_nulls=false` -> transition under `skip_nulls=true` MUST clean up stale null `_idx/` entry!
    //    3a. legacy null -> null with skip_nulls=true
    let _, ok_l1 = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "users", "u1005", doc_null[..], inames[..], ipaths[..], true);
    //    3b. legacy null -> non-null with skip_nulls=true
    let _, ok_l2 = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "users", "u1006", doc_val[..], inames[..], ipaths[..], true);
    //    3c. legacy null -> missing field `{}` with skip_nulls=true
    var doc_miss: u8[>..] = [];
    check(json::jsonb_encode("{\"active\":false}", doc_miss), "encode miss");
    let _, ok_l3 = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "users", "u1007", doc_miss[..], inames[..], ipaths[..], true);
    check(ok_l1 && ok_l2 && ok_l3, "legacy null transitions");
    let a_leg, ok_aleg = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "users", "email");
    check(ok_aleg && a_leg.null_keys == 92 && a_leg.total_keys == 98,
          "all 3 legacy null transitions cleaned stale _idx/ null keys (95->92 null, 100->98 total)");

    //    3d. Reverse transitions (`skip_nulls=true` sparse null -> updated with `skip_nulls=false`!):
    //        (a) -> null MUST materialize `_idx/` null key (not skipped as no-op!),
    //        (b) -> non-null MUST add key with LSN delta==2 (0 spurious tombstone!),
    //        (c) -> missing field `{}` MUST emit LSN delta==1 (0 spurious tombstone!).
    let lsn_r1 = kv1.global_lsn;
    let _, ok_r1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1020", doc_null[..], inames[..], ipaths[..], false);
    check(ok_r1 && kv1.global_lsn == lsn_r1 + 2, "reverse sparse-null -> dense-null materializes _idx null entry");
    let a_r1, ok_ar1 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "email");
    check(ok_ar1 && a_r1.total_keys == 6 && a_r1.null_keys == 1 && a_r1.est_waste_bytes == 60,
          "reverse sparse-null -> dense-null audit sees 1 null key");
    let lsn_r2 = kv1.global_lsn;
    let _, ok_r2 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1021", doc_val[..], inames[..], ipaths[..], false);
    check(ok_r2 && kv1.global_lsn == lsn_r2 + 2, "reverse sparse-null -> dense non-null emits 2 ops (0 spurious del)");
    let lsn_r3 = kv1.global_lsn;
    let _, ok_r3 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1022", doc_miss[..], inames[..], ipaths[..], false);
    check(ok_r3 && kv1.global_lsn == lsn_r3 + 1, "reverse sparse-null -> missing field emits 1 op (0 spurious del)");
    // Clean u1020/u1021 back to sparse-null before section 4 assertions.
    let _, ok_rc1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1020", doc_null[..], inames[..], ipaths[..], true);
    let _, ok_rc2 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "u1021", doc_null[..], inames[..], ipaths[..], true);
    check(ok_rc1 && ok_rc2, "restore u1020/u1021");

    // 4. Atomic `kv_doc_del_indexed`: non-null, sparse-null, missing-field, legacy-null, and absent doc!
    let _, ok_d1 = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "u1000", inames[..], ipaths[..]);
    let lsn_sp_del = kv1.global_lsn;
    let _, ok_d2 = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "u1010", inames[..], ipaths[..]);
    let lsn_ms_del = kv1.global_lsn;
    let _, ok_dm = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "u1022", inames[..], ipaths[..]);
    let _, ok_d3 = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "does_not_exist", inames[..], ipaths[..]);
    let _, ok_d4 = gfork_kv::kv_doc_del_indexed(kv2, core2, dev2, s2, "users", "u1008", inames[..], ipaths[..]);
    check(ok_d1 && ok_d2 && ok_dm && ok_d3 && ok_d4, "kv_doc_del_indexed calls");
    check(lsn_ms_del == lsn_sp_del + 1 && kv1.global_lsn == lsn_ms_del + 1,
          "deleting sparse-null & missing-field docs emit 1 op each (_doc only), 0 spurious _idx tombstones");
    let a_d1, ok_ad1 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "email");
    let a_d2, ok_ad2 = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "users", "email");
    check(ok_ad1 && a_d1.total_keys == 4 && a_d1.null_keys == 0, "del non-null removed its _idx entry");
    check(ok_ad2 && a_d2.null_keys == 91 && a_d2.total_keys == 97, "del legacy-null removed its stale _idx null entry");
    var check_gone: u8[>..] = [];
    let found_g, ok_fg = gfork_kv::kv_get(kv1, core1, dev1, s1, "_doc/users/u1000", check_gone);
    check(ok_fg && !found_g, "deleted _doc is gone");

    // 5. Empty audit, exact 256-key page boundary, >256 paginated audit, Cold-evicted parity, & fail-closed args
    let a_emp, ok_aemp = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "empty_coll", "email");
    check(ok_aemp && a_emp.total_keys == 0 && a_emp.null_keys == 0 && a_emp.est_waste_bytes == 0,
          "empty index audit returns (0,0,0)");
    for i in 0..256 {
        let pk = str("e", 1000 + i);
        let _, ok = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "exact256", pk[..], doc_null[..], inames[..], ipaths[..], false);
        check(ok, "exact256 null");
    }
    let a_256, ok_a256 = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "exact256", "email");
    check(ok_a256 && a_256.total_keys == 256 && a_256.null_keys == 256,
          "exact PAGE_LIM=256 boundary audit exits cleanly");

    for i in 0..270 {
        let pk = str("p", 1000 + i);
        if i < 5 {
            let _, ok = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "big", pk[..], doc_val[..], inames[..], ipaths[..], false);
            check(ok, "big non-null");
        } else {
            let _, ok = gfork_kv::kv_doc_put_indexed(kv2, core2, dev2, s2, "big", pk[..], doc_null[..], inames[..], ipaths[..], false);
            check(ok, "big null");
        }
    }
    // Flush & evict Hot RAM -> Cold SST, then verify audit & legacy-null delete across Cold storage!
    check(gfork_kv::kv_flush_cold(kv2, core2, dev2, s2, true), "kv_flush_cold evict");
    // `_idx/big/email/\0p1005` (21B) + `p1005` (5B) + 32B = 58B * 265 = 15370B!
    let a_big, ok_abig = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "big", "email");
    check(ok_abig && a_big.total_keys == 270 && a_big.null_keys == 265 && a_big.est_waste_bytes == 15370,
          "paginated & cold-evicted kv_doc_index_audit exact (270/265/15370B)");
    let _, ok_cdel = gfork_kv::kv_doc_del_indexed(kv2, core2, dev2, s2, "big", "p1005", inames[..], ipaths[..]);
    check(ok_cdel, "cold-evicted legacy-null kv_doc_del_indexed");
    let a_big2, ok_abig2 = gfork_kv::kv_doc_index_audit(kv2, core2, dev2, s2, "big", "email");
    check(ok_abig2 && a_big2.total_keys == 269 && a_big2.null_keys == 264,
          "cold-evicted legacy-null delete removed cold _idx null entry");

    let _, bad_a1 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "", "email");
    let _, bad_a2 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "");
    let _, bad_a3 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "a/b", "email");
    let _, bad_a4 = gfork_kv::kv_doc_index_audit(kv1, core1, dev1, s1, "users", "e/mail");
    let empty_paths: (const u8[:])[0] = [];
    let bad_inames: (const u8[:])[1] = ["bad/idx"];
    let _, bad_p1 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "x", doc_null[..], inames[..], empty_paths[..]);
    let _, bad_p2 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "a/b", "x", doc_null[..], inames[..], ipaths[..]);
    let _, bad_p3 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "", doc_null[..], inames[..], ipaths[..]);
    let _, bad_p4 = gfork_kv::kv_doc_put_indexed(kv1, core1, dev1, s1, "users", "x", doc_null[..], bad_inames[..], ipaths[..]);
    let _, bad_d1 = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "x", inames[..], empty_paths[..]);
    let _, bad_d2 = gfork_kv::kv_doc_del_indexed(kv1, core1, dev1, s1, "users", "", inames[..], ipaths[..]);
    let bad_sc = gfork_kv::kv_doc_scan_index(kv1, core1, dev1, s1, "a/b", "email", "", 10, spks, skeys);
    check(!bad_a1 && !bad_a2 && !bad_a3 && !bad_a4 && !bad_p1 && !bad_p2 && !bad_p3 && !bad_p4 && !bad_d1 && !bad_d2 && !bad_sc,
          "fail-closed empty & slash-aliasing args across put/del/scan/audit");

    var msg: u8[>..] = [];
    format(msg, "PHASE53C_KV_SPARSE_IDX_VERIFY: 5/5 PASS (sparse_wal=", core1.wal_archive.len,
           "B/", kv1.global_lsn, "ops vs dense_wal=", core2.wal_archive.len, "B/", kv2.global_lsn,
           "ops, dense_waste=", a_dense.est_waste_bytes, "B)\n");
    write_stdout(msg[..]);
}
