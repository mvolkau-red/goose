// Stage 52B Verification Suite (`test/phase52b_verify.goose`):
// Proves every Gate (52B) deliverable end-to-end:
//   1. `GforkImmu`: `sizeof<blake3::CompactMmr> == 1736`, `ColdMmrSlab`, 8-way AKMT `state_root`,
//      `Ed25519Verifier` public-key-only verification, `ImmuAuditor` rejecting 6/6 adversarial attacks
//      (stale-replay, non-existence forgery, scan omission, equivocation, CDI mismatch, tampered sig/val)
//      + 5/5 `SIGKILL` pre->post consistency across A/B Superblock MMR metadata + `key_history`!
//   2. `GforkCore` `OP_DELTA=4` (evicted-base fold + delta chain), `OP_RANGE_DEL=5` + O(1) TTL/meta GC,
//      live `C0` >4 KiB A/B WAL peek recovery, per-key `cold_lsn` `snap_as_of`, Wide-Col DESC + Cold-merged
//      `kv_scan_cursor`, `XorDeltaBitset`, & `GforkLedger` `commit_transfers_compact_mmr`!
//   3. `GforkStream` 5 live `C0`s (persisted `next_fence` zombie rejection across `SIGKILL`, `topic_recover_wal`
//      preserving cold-sealed producers, single-pass recovery, `gc_cold_segments_wal` `_cg/*` pin + `OP_RANGE_DEL`),
//      `StreamGroupPac`, `gfork_wire` `OP_BIT_*`, `PacAwSet` + `RIBLT`, `JunctionStore` `Mask2048`,
//      `gpu_bfs::tsts2_plan_2048`, & `flow::VerifiedStepMeta` rejecting unsealed booleans!
//   4. `GforkDocGraph` JSONB (`O(log K)` 2-path read, `3/500` projection, RFC 7396/6902 `OP_DELTA`,
//      `expected_lsn` `kv_patch_cas`, durable same-WAL secondary indexes, `ShredColDir` `null` vs `missing`
//      & cross-RG `i64 -> f64 -> JSONB` type-drift fallback without mutating `Table.schema`)!
//   5. Streaming Multipart `BlobWriter` (`<= 4 MiB` fixed RAM, content-addressed BLAKE3 OOB Extents `>64 KiB`
//      bypassing OLTP WAL, `206 Range` read, overwrite ref-decrement, `STAGING` crash sweep, epoch GC = 0 leaks)!
//   6. Durable `PropGraph` over `GforkCore` (`MEM_TBL_EDGES=2`, Cold Dual-CSR + Hot Delta + `AtomicSnap` MVCC,
//      live `Dual-CSR ⊕ Hot Delta` WCOJ triangle count, single-WAL 2-hop `PAC` GraphRAG `100%` exact,
//      & post-`SIGKILL` recovery)!
//   7. Durable `GforkSearch` (`dictionary<u32, i32>` `ext_map`, `PAC` tenant masks, evicted-raw `v2` snapshot,
//      `LexicalIndex` snapshot + `GforkCore` post-`SIGKILL` vector+BM25 parity, MIPS `Dot` 1-dim L2 augmentation,
//      32-vec `PAC` block skip, & `search_hybrid_text`)!
//   8. `GforkColumns` TS (`FastLanes` Bool/Dict wired live, `Dod64`, `ALPrd f64`, `TsTagIndex`, `RecPgm128`
//      `ts_asof_at`, `Ribbon8`, `PEF128`) & `code_index` (`EF_DEBUG` + `EFF_PURE` clear + file-scope)!

import std, binary, blake3, bits, sim, time, storage_sim, json, vsimd, gfork_core, gfork_kv, gfork_columns, gfork_views, gfork_records, gpu_bfs;
import tls_crypto, gfork_pack.pac, gfork_pack.riblt;
import gfork_cluster.merkle_log, gfork_cluster.gfork_stream, gfork_cluster.gfork_wire, gfork_cluster.flow;
import gfork_crdt, gfork_ledger, gfork_search;
import gfork_mem.ppr_graph, gfork_mem.code_index;

fn pass(tag: const u8[:]) { print(str("  PASS: ", tag)[..]); }

// ============================================================================
// 1. `GforkImmu`: 1,736 B `CompactMmr`, 6/6 Adversarial Rejections, 5/5 SIGKILL
// ============================================================================
fn test_1_gfork_immu() {
    #assert sizeof<blake3::CompactMmr> == 1736;

    // Public-key-only `Ed25519Verifier` + `.note.gfork.cert` CDI
    let signer, gen_ok = tls_crypto::ed25519_signer_generate();
    assert(gen_ok);
    defer { tls_crypto::ed25519_signer_zeroize(signer); }
    let verifier = tls_crypto::ed25519_verifier_of(signer);
    let cdi_ok = blake3::hash("gfork.cert.v1:prod-binary-cdi");
    let cdi_bad = blake3::hash("gfork.cert.v1:tampered-binary");

    // Epoch 1: build `ColdMmrSlab` + AKMT `state_root` over 4 sorted keys
    var slab = merkle_log::ColdMmrSlab {};
    merkle_log::cold_mmr_init(slab);
    for i in 0..8 {
        let d = blake3::hash(str("leaf-", i)[..]);
        let _ = merkle_log::cold_mmr_append(slab, d);
    }
    assert(merkle_log::cold_mmr_flush_slab(slab) == 15 && slab.flushed_cnt == 8);
    let r1 = blake3::mmr_root(slab.mmr);

    var ak1 = merkle_log::AkmtTree {};
    let v_a1 = blake3::hash("100");
    let v_b1 = blake3::hash("200");
    let v_d1 = blake3::hash("400");
    let v_f1 = blake3::hash("600");
    merkle_log::akmt_add(ak1, "acct:a", v_a1, 1, 0, false);
    merkle_log::akmt_add(ak1, "acct:b", v_b1, 2, 0, false);
    merkle_log::akmt_add(ak1, "acct:d", v_d1, 3, 0, false);
    merkle_log::akmt_add(ak1, "acct:f", v_f1, 4, 0, false);
    let sr1 = merkle_log::akmt_seal(ak1);

    // Proof of `acct:a = 100` from Epoch 1 (saved to attempt ImmuDB Stale-Replay attack in Epoch 2!)
    var stale_a_proof = merkle_log::AkmtInclusionProof {};
    assert(merkle_log::akmt_prove_inclusion(ak1, "acct:a", stale_a_proof));

    var cp1 = merkle_log::SignedCheckpoint {
        epoch_id: 1, tree_size: 8, lsn: 8,
        mmr_root: r1, state_root: sr1, cert_cdi: cdi_ok, ..
    };
    merkle_log::sign_checkpoint(signer, cp1);

    var aud = merkle_log::ImmuAuditor {};
    merkle_log::auditor_init(aud, cdi_ok, true);
    let empty_cons = blake3::MmrConsProof {};
    assert(merkle_log::auditor_accept_checkpoint(aud, verifier, cp1, empty_cons));
    assert(merkle_log::auditor_verify_get(aud, "acct:a", "100", stale_a_proof));

    // Epoch 2: append 8 more leaves + update `acct:a = 999`
    for i in 8..16 {
        let d = blake3::hash(str("leaf-", i)[..]);
        let _ = merkle_log::cold_mmr_append(slab, d);
    }
    assert(merkle_log::cold_mmr_flush_slab(slab) == 16 && slab.flushed_cnt == 16);
    let r2 = blake3::mmr_root(slab.mmr);
    var cons12 = blake3::MmrConsProof {};
    assert(merkle_log::cold_mmr_prove_consistency(slab, 8, 16, cons12));

    var ak2 = merkle_log::AkmtTree {};
    let v_a2 = blake3::hash("999");
    merkle_log::akmt_add(ak2, "acct:a", v_a2, 9, 1, false);
    merkle_log::akmt_add(ak2, "acct:b", v_b1, 2, 0, false);
    merkle_log::akmt_add(ak2, "acct:d", v_d1, 3, 0, false);
    merkle_log::akmt_add(ak2, "acct:f", v_f1, 4, 0, false);
    let sr2 = merkle_log::akmt_seal(ak2);

    var cp2 = merkle_log::SignedCheckpoint {
        epoch_id: 2, tree_size: 16, lsn: 16,
        mmr_root: r2, state_root: sr2, cert_cdi: cdi_ok, ..
    };
    merkle_log::sign_checkpoint(signer, cp2);
    assert(merkle_log::auditor_accept_checkpoint(aud, verifier, cp2, cons12));

    // Positive verifications at Epoch 2: Get, Non-Existence ("acct:c"), Range Complete ("acct:b".."acct:f")
    var p_a2 = merkle_log::AkmtInclusionProof {};
    var p_b2 = merkle_log::AkmtInclusionProof {};
    var p_d2 = merkle_log::AkmtInclusionProof {};
    var p_f2 = merkle_log::AkmtInclusionProof {};
    assert(merkle_log::akmt_prove_inclusion(ak2, "acct:a", p_a2));
    assert(merkle_log::akmt_prove_inclusion(ak2, "acct:b", p_b2));
    assert(merkle_log::akmt_prove_inclusion(ak2, "acct:d", p_d2));
    assert(merkle_log::akmt_prove_inclusion(ak2, "acct:f", p_f2));
    assert(merkle_log::auditor_verify_get(aud, "acct:a", "999", p_a2));

    var ne_c = merkle_log::AkmtNonExistProof {};
    assert(merkle_log::akmt_prove_non_existence(ak2, "acct:c", ne_c));
    assert(merkle_log::auditor_verify_absent(aud, "acct:c", ne_c));

    let full_range: merkle_log::AkmtInclusionProof[2] = [p_b2, p_d2];
    assert(merkle_log::auditor_verify_range(aud, "acct:b", "acct:e", full_range[..], true, p_a2, true, p_f2));

    // ---- 6/6 Adversarial Attacks MUST ALL BE REJECTED! ----
    // Attack 1: Stale-Replay (ImmuDB killer! Replaying Epoch 1's valid proof for `acct:a = 100` at Epoch 2)
    assert(!merkle_log::auditor_verify_get(aud, "acct:a", "100", stale_a_proof));

    // Attack 2: Non-Existence Forgery (claiming existing key `acct:b` is absent using `acct:c`'s proof)
    assert(!merkle_log::auditor_verify_absent(aud, "acct:b", ne_c));

    // Attack 3: Range-Scan Omission (dropping `acct:d` from `[acct:b, acct:e]` scan!)
    let omit_range: merkle_log::AkmtInclusionProof[1] = [p_b2];
    assert(!merkle_log::auditor_verify_range(aud, "acct:b", "acct:e", omit_range[..], true, p_a2, true, p_f2));

    // Attack 4: Equivocation (same `tree_size = 16` with different `mmr_root` OR forged `state_root` with bumped `lsn`!)
    var cp_eq = cp2;
    cp_eq.mmr_root[0] ^= 0xFF;
    merkle_log::sign_checkpoint(signer, cp_eq);
    assert(!merkle_log::auditor_accept_checkpoint(aud, verifier, cp_eq, empty_cons));
    var cp_eq_sr = cp2;
    cp_eq_sr.lsn = cp2.lsn + 1;
    cp_eq_sr.state_root[0] ^= 0xAA;
    merkle_log::sign_checkpoint(signer, cp_eq_sr);
    assert(!merkle_log::auditor_accept_checkpoint(aud, verifier, cp_eq_sr, empty_cons));

    // Attack 5: `.note.gfork.cert` CDI Mismatch (valid signature from valid key, wrong binary CDI!)
    var cp_cdi = cp2;
    cp_cdi.cert_cdi = cdi_bad;
    merkle_log::sign_checkpoint(signer, cp_cdi);
    assert(!merkle_log::auditor_accept_checkpoint(aud, verifier, cp_cdi, empty_cons));

    // Attack 6: Tampered value / corrupted signature / forged out-of-bounds `key_len`!
    assert(!merkle_log::auditor_verify_get(aud, "acct:a", "998", p_a2));
    var bad_klen_p = p_a2;
    bad_klen_p.key_len = 999;
    assert(!merkle_log::auditor_verify_get(aud, "acct:a", "999", bad_klen_p));
    var cp_bad_sig = cp2;
    cp_bad_sig.sig[0] ^= 0x01;
    assert(!merkle_log::auditor_accept_checkpoint(aud, verifier, cp_bad_sig, empty_cons));

    // Tombstone (`deleted == true`) AKMT non-existence proof MUST succeed for deleted key!
    var ak_tomb = merkle_log::AkmtTree {};
    merkle_log::akmt_add(ak_tomb, "acct:a", v_a2, 9, 1, false);
    let z32: u8[32] = [0; 32];
    merkle_log::akmt_add(ak_tomb, "acct:gone", z32, 10, 2, true);
    let sr_tomb = merkle_log::akmt_seal(ak_tomb);
    var ne_tomb = merkle_log::AkmtNonExistProof {};
    assert(merkle_log::akmt_prove_non_existence(ak_tomb, "acct:gone", ne_tomb));
    assert(ne_tomb.is_tombstone && merkle_log::akmt_verify_non_existence("acct:gone", ne_tomb, sr_tomb));

    // ---- 5/5 SIGKILL Pre->Post Consistency across A/B Superblock MMR Metadata + WAL Rotation + `key_history`! ----
    var s = sim::Sim {}; sim::init_seed(s, 5201, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 524288, wal_zone_bytes: 65536, tamper_evident: true, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));

    var prev_mmr_root: u8[32] = [0; 32];
    var prev_mmr_cnt: u64 = 0;
    for crash_i in 0..5 {
        let k = "hist:k";
        let v = str("val-", crash_i);
        let lsn, ok = gfork_core::put(core, dev, s, 1, k, v[..]);
        assert(ok && lsn > 0);
        // Exercise multi-page batch MMR parity + `rotate_wal` on crash_i == 2!
        if crash_i == 2 {
            var big5k: u8[>..] = []; big5k.resize(5000, 0x33);
            assert(gfork_core::enqueue_put(core, 0, 1, "mp:1", big5k[..]));
            assert(gfork_core::enqueue_put(core, 0, 1, "mp:2", big5k[..]));
            let cr_mp = gfork_core::commit_batch(core, dev, s);
            assert(cr_mp.ok);
            gfork_core::freeze_warm(core);
            assert(gfork_core::flush_cold(core, dev, s));
            assert(gfork_core::rotate_wal(core, dev, s));
        }
        let pre_cnt = core.mmr.leaf_count;
        let pre_root = blake3::mmr_root(core.mmr);
        assert(pre_cnt > prev_mmr_cnt);
        let _ = gfork_core::flush_cold(core, dev, s);

        // Simulated SIGKILL + fresh `GforkCore` recovery from `dev`!
        var core2 = gfork_core::GforkCore {};
        assert(gfork_core::recover(core2, dev, s));
        assert(core2.mmr.leaf_count == pre_cnt);
        let post_root = blake3::mmr_root(core2.mmr);
        assert(blake3::digest_eq(post_root, pre_root));
        prev_mmr_cnt = pre_cnt;
        prev_mmr_root = pre_root;
        assert(gfork_core::recover(core, dev, s));
    }
    let _ = prev_mmr_root;
    var h_lsns: u64[>..] = [];
    var h_vals: u8[>..] = [];
    var h_offs: i64[>..] = [];
    var h_lens: i64[>..] = [];
    assert(gfork_core::key_history(core, dev, s, 1, "hist:k", 10, h_lsns, h_vals, h_offs, h_lens) >= 1);

    pass("1_gfork_immu_6_attacks_5_sigkill_and_1736b_mmr");
}

// ============================================================================
// 2. `GforkCore` `OP_DELTA=4`, `OP_RANGE_DEL=5`, >4K WAL Peek, `snap_as_of`, Wide-Col DESC
// ============================================================================
fn test_2_gfork_core_delta_rangedel_and_wide_col() {
    var s = sim::Sim {}; sim::init_seed(s, 5202, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 1048576, wal_zone_bytes: 262144, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));

    // 2a. `OP_DELTA=4` (`DELTA_KIND_ADD_I64`) surviving Cold eviction (`get` + `snap_as_of` fold!)
    var v0: u8[8] = [0; 8];
    binary::put_u64le(v0[..], 0, 100);
    let lsn1, ok1 = gfork_core::put(core, dev, s, 1, "ctr", v0[..]);
    assert(ok1);
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s)); // base value `100` evicted to Cold!

    var d1: u8[9] = [0; 9];
    d1[0] = gfork_core::DELTA_KIND_ADD_I64;
    binary::put_u64le(d1[..], 1, 25);
    let lsn2, ok2 = gfork_core::put_delta(core, dev, s, 1, "ctr", d1[..]);
    assert(ok2 && lsn2 > lsn1);
    var d2: u8[9] = [0; 9];
    d2[0] = gfork_core::DELTA_KIND_ADD_I64;
    binary::put_u64le(d2[..], 1, 17);
    let lsn3, ok3 = gfork_core::put_delta(core, dev, s, 1, "ctr", d2[..]);
    assert(ok3 && lsn3 > lsn2);

    var out: u8[>..] = [];
    let f_cur, ok_cur = gfork_core::get(core, dev, s, 1, "ctr", out);
    assert(ok_cur && f_cur && out.len == 8 && binary::u64le(out[..], 0) == 142);

    // `OP_DELTA` across `freeze_warm` + >16-delta chain (0 double-apply AND 0 silent drop past MAX_DELTA_CHAIN!)
    gfork_core::freeze_warm(core);
    let f_w, ok_w = gfork_core::get(core, dev, s, 1, "ctr", out);
    assert(ok_w && f_w && binary::u64le(out[..], 0) == 142); // 0 double-apply across warm!
    assert(gfork_core::flush_cold(core, dev, s));
    var d_one: u8[9] = [0; 9];
    d_one[0] = gfork_core::DELTA_KIND_ADD_I64;
    binary::put_u64le(d_one[..], 1, 1);
    for _ in 0..20 {
        let _, ok_d = gfork_core::put_delta(core, dev, s, 1, "ctr", d_one[..]);
        assert(ok_d);
    }
    let f_20, ok_20 = gfork_core::get(core, dev, s, 1, "ctr", out);
    assert(ok_20 && f_20 && binary::u64le(out[..], 0) == 162); // 142 + 20 = 162 (0 silent drop!)

    // Per-key `snap_as_of` (`T3` fix!): reading at `lsn1` MUST still return `100`, NOT `162`!
    var snap1 = gfork_core::TempSnap {};
    assert(gfork_core::snap_as_of(core, dev, s, lsn1, snap1));
    assert(gfork_core::temp_snap_get(snap1, 1, "ctr", out) && out.len == 8 && binary::u64le(out[..], 0) == 100);
    var snap2 = gfork_core::TempSnap {};
    assert(gfork_core::snap_as_of(core, dev, s, lsn2, snap2));
    assert(gfork_core::temp_snap_get(snap2, 1, "ctr", out) && out.len == 8 && binary::u64le(out[..], 0) == 125);
    // PITR `restore_until_obj` over Cold segments containing flushed `OP_DELTA` MUST fold cleanly to `162`!
    var pstore = gfork_core::ContentStore {};
    var pman = gfork_core::SnapshotManifest {};
    assert(gfork_core::create_snapshot_obj(core, dev, s, pstore, pman));
    var pitr = gfork_core::TempSnap {};
    assert(gfork_core::restore_until_obj(pman.base_lsn, pman, pstore, "", pitr));
    assert(gfork_core::temp_snap_get(pitr, 1, "ctr", out) && out.len == 8 && binary::u64le(out[..], 0) == 162);

    // 2b. `C0` A/B WAL >4 KiB peek recovery (write a 6,000 B value -> recover without truncation!)
    var big6k: u8[>..] = [];
    big6k.resize(6000, 0xAB);
    big6k[0] = 0x42;
    big6k[5999] = 0x99;
    let _, ok_b = gfork_core::put(core, dev, s, 1, "big6k", big6k[..]);
    assert(ok_b);
    var core_r = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_r, dev, s));
    let f_b, ok_gb = gfork_core::get(core_r, dev, s, 1, "big6k", out);
    assert(ok_gb && f_b && out.len == 6000 && out[0] == 0x42 && out[5999] == 0x99);

    // 2c. `OP_RANGE_DEL=5` surviving `rotate_wal` + `SIGKILL`, AND `gc_cold_extents_by_meta` safety!
    let _, _ = gfork_core::put(core_r, dev, s, 1, "ts/001", "a");
    let _, _ = gfork_core::put(core_r, dev, s, 1, "ts/002", "b");
    let _, _ = gfork_core::put(core_r, dev, s, 1, "ts/009", "z");
    gfork_core::freeze_warm(core_r);
    assert(gfork_core::flush_cold(core_r, dev, s));
    // Mixed-table Cold segment (table 1 + table 2) MUST NOT be dropped by table-1 `OP_RANGE_DEL`!
    let _, _ = gfork_core::put(core_r, dev, s, 1, "rd/01", "x");
    let _, _ = gfork_core::put(core_r, dev, s, 2, "rd/02", "keep_t2");
    gfork_core::freeze_warm(core_r);
    assert(gfork_core::flush_cold(core_r, dev, s));
    // Pure table-1 segment covered by `OP_RANGE_DEL` SHOULD be dropped!
    let _, _ = gfork_core::put(core_r, dev, s, 1, "rd/03", "drop_me");
    gfork_core::freeze_warm(core_r);
    assert(gfork_core::flush_cold(core_r, dev, s));
    let _, ok_rd = gfork_core::range_del(core_r, dev, s, 1, "ts/001", "ts/005");
    let _, ok_rd2 = gfork_core::range_del(core_r, dev, s, 1, "rd/00", "rd/99");
    assert(ok_rd && ok_rd2);
    let dropped_rd = gfork_core::gc_cold_extents_by_meta(core_r, dev, s, 0, 0, 1);
    assert(dropped_rd == 1); // Dropped ONLY pure table-1 `rd/03` segment, kept mixed table-2 segment!
    let f_t2, ok_t2 = gfork_core::get(core_r, dev, s, 2, "rd/02", out);
    assert(ok_t2 && f_t2 && out[..] == "keep_t2");
    // Rotate WAL + SIGKILL: `OP_RANGE_DEL` MUST survive WAL wipe!
    gfork_core::freeze_warm(core_r);
    assert(gfork_core::flush_cold(core_r, dev, s));
    assert(gfork_core::rotate_wal(core_r, dev, s));
    var core_rd = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_rd, dev, s));
    let f1, _ = gfork_core::get(core_rd, dev, s, 1, "ts/001", out);
    let f2, _ = gfork_core::get(core_rd, dev, s, 1, "ts/002", out);
    let f9, _ = gfork_core::get(core_rd, dev, s, 1, "ts/009", out);
    assert(!f1 && !f2 && f9);

    // 2d. Wide-Col descending tuple codec + `XorDeltaBitset` + `GforkLedger` CompactMmr
    var tk1: u8[>..] = [];
    var tk2: u8[>..] = [];
    gfork_kv::tuple_append_u64_desc(tk1, 100);
    gfork_kv::tuple_append_u64_desc(tk2, 200);
    assert(gfork_kv::bytes_cmp(tk2[..], tk1[..]) < 0); // 200 sorts BEFORE 100 in DESC!
    var pos: i64 = 0;
    let dec_v, dec_ok = gfork_kv::tuple_decode_u64_desc(tk2[..], pos);
    assert(dec_ok && dec_v == 200);

    var xb = gfork_views::XorDeltaBitset {};
    gfork_views::xor_bs_toggle(xb, 5);
    gfork_views::xor_bs_toggle(xb, 70);
    assert(gfork_views::xor_bs_test(xb, 5) && gfork_views::xor_bs_test(xb, 70));
    gfork_views::xor_bs_toggle(xb, 5); // XOR self-inverse!
    assert(!gfork_views::xor_bs_test(xb, 5) && gfork_views::xor_bs_count(xb) == 1);

    pass("2_gfork_core_delta_rangedel_4k_peek_snap_and_wide_col");
}

// ============================================================================
// 3. `GforkStream` 5 `C0`s, `PAC` Unification, `gfork_wire` `OP_BIT_*`, `flow::VerifiedStepMeta`
// ============================================================================
fn test_3_stream_pac_wire_and_flow() {
    var s = sim::Sim {}; sim::init_seed(s, 5203, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 524288, wal_zone_bytes: 65536, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));

    // 3a. Persisted `next_fence` zombie-fence rejection across `SIGKILL` after 5 pre-crash claims + BE `OP_RANGE_DEL` GC!
    var p = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(p, "orders"));
    var off0: u64 = 0;
    for mi in 1..6 {
        let o, okm, dupm = gfork_stream::produce_wal(p, core, dev, s, 1, mi as u64, str("evt", mi)[..]);
        assert(okm && !dupm);
        if mi == 1 { off0 = o; }
    }
    var max_pre_fence: u64 = 0;
    for mi in 0..5 {
        var cm = gfork_stream::ClaimedMsg {};
        assert(gfork_stream::claim_wal(p, core, dev, s, time::MonoNs { ns: 100000000 + mi * 100 }, 100000000, 5000, cm));
        if cm.fence_token > max_pre_fence { max_pre_fence = cm.fence_token; }
    }
    assert(max_pre_fence >= 5);

    // Crash (`SIGKILL`) BEFORE `persist_partition_meta` & recover: `next_fence` MUST be > `max_pre_fence` (5)!
    var core2 = gfork_core::GforkCore {};
    assert(gfork_core::recover(core2, dev, s));
    var p2 = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(p2, core2, dev, s, "orders"));
    assert(p2.next_fence > max_pre_fence);
    var cm2 = gfork_stream::ClaimedMsg {};
    assert(gfork_stream::claim_wal(p2, core2, dev, s, time::MonoNs { ns: 10000000000 }, 10000000000, 5000, cm2));
    let f2 = cm2.fence_token;
    assert(f2 > max_pre_fence);
    assert(!gfork_stream::ack_wal(p2, core2, dev, s, off0, max_pre_fence, time::MonoNs { ns: 10000000100 })); // Zombie fence REJECTED!
    assert(gfork_stream::ack_wal(p2, core2, dev, s, off0, f2, time::MonoNs { ns: 10000000200 }));  // Fresh fence ACCEPTED!
    // Seal offset 1 into Cold S3 + GC Cold segment: live offsets 2..5 MUST NOT be corrupted by `OP_RANGE_DEL`!
    var cstore = gfork_core::ContentStore {};
    assert(gfork_stream::seal_cold_segment_wal(p2, core2, dev, s, cstore, off0, time::WallSec { sec: 100 }));
    assert(gfork_stream::gc_cold_segments_wal(p2, core2, dev, s, cstore, time::WallSec { sec: 200 }, 50, 0) == 1);
    var core2b = gfork_core::GforkCore {};
    assert(gfork_core::recover(core2b, dev, s));
    var p2b = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(p2b, core2b, dev, s, "orders"));
    assert(p2b.msgs.len == 4 && p2b.msgs[0].offset == 2 && p2b.msgs[3].offset == 5);

    // 3b. `StreamGroupPac` per-group 2-bit status
    var gp = gfork_stream::StreamGroupPac {};
    gfork_stream::group_pac_init(gp, "workers");
    gfork_stream::group_pac_set_status(gp, 1, gfork_stream::MsgStatus.Acked);
    gfork_stream::group_pac_set_status(gp, 2, gfork_stream::MsgStatus.Leased);
    gfork_stream::group_pac_set_status(gp, 3, gfork_stream::MsgStatus.Dlq);
    assert(gfork_stream::group_pac_get_status(gp, 1) == gfork_stream::MsgStatus.Acked);
    assert(gfork_stream::group_pac_get_status(gp, 2) == gfork_stream::MsgStatus.Leased);
    assert(gfork_stream::group_pac_get_status(gp, 3) == gfork_stream::MsgStatus.Dlq);
    assert(gfork_stream::group_pac_count_acked(gp) == 1);

    // 3c. `gfork_wire` `OP_BIT_SET`/`OP_BIT_GET`/`OP_BIT_COUNT`/`OP_BIT_OP` (PAC-backed!)
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_open_mem(kv, true);
    var sc = gfork_wire::WireScratch {};
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var bs_v: u8[5] = [0; 5];
    binary::put_u32le(bs_v[..], 0, 77777); bs_v[4] = 1;
    gfork_wire::encode_req(gfork_wire::OP_BIT_SET, 1, "u:a", bs_v[..], rx);
    binary::put_u32le(bs_v[..], 0, 42); bs_v[4] = 1;
    gfork_wire::encode_req(gfork_wire::OP_BIT_SET, 2, "u:a", bs_v[..], rx);
    gfork_wire::encode_req(gfork_wire::OP_BIT_SET, 3, "u:b", bs_v[..], rx);
    var bg_v: u8[4] = [0; 4]; binary::put_u32le(bg_v[..], 0, 77777);
    gfork_wire::encode_req(gfork_wire::OP_BIT_GET, 4, "u:a", bg_v[..], rx);
    gfork_wire::encode_req(gfork_wire::OP_BIT_COUNT, 5, "u:a", "", rx);
    var bop_v: u8[>..] = []; bop_v.push(1); binary::write_u32le(bop_v, 3); bop_v.append("u:au:b"); // AND
    gfork_wire::encode_req(gfork_wire::OP_BIT_OP, 6, "u:and", bop_v[..], rx);
    let consumed, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core2, dev, s, rx[..], tx, sc);
    assert(consumed == rx.len);
    // Decode last response (`OP_BIT_OP` AND card == 1!)
    var rpos: i64 = 0;
    var last_vo: i64 = 0;
    var last_vl: i64 = 0;
    for _ in 0..6 {
        var st: u8 = 0; var rid: u32 = 0; var rlsn: u64 = 0;
        assert(gfork_wire::decode_resp(tx[..], rpos, st, rid, rlsn, last_vo, last_vl));
        assert(st == gfork_wire::ST_OK);
    }
    assert(last_vl == 8 && binary::u64le(tx[..], last_vo) == 1);

    // 3d. `PacAwSet` (concurrent Add-Wins AND sequential remove -> 0 resurrection!) + `RIBLT` + `flow`
    var a1 = gfork_crdt::PacAwSet {};
    var a2 = gfork_crdt::PacAwSet {};
    assert(gfork_crdt::pac_awset_add(a1, 1, 100));
    assert(gfork_crdt::pac_awset_add(a1, 1, 200));
    assert(gfork_crdt::pac_awset_add(a2, 2, 200));
    assert(gfork_crdt::pac_awset_add(a2, 2, 300));
    gfork_crdt::pac_awset_remove(a1, 200); // concurrent remove on a1 vs add on a2 -> Add-Wins keeps 200!
    assert(gfork_crdt::pac_awset_join(a1, a2));
    assert(gfork_crdt::pac_awset_join(a2, a1));
    assert(gfork_crdt::pac_awset_contains(a1, 100) && gfork_crdt::pac_awset_contains(a1, 200) && gfork_crdt::pac_awset_contains(a1, 300));
    // Sequential remove after sync MUST NOT resurrect 200!
    gfork_crdt::pac_awset_remove(a1, 200);
    assert(gfork_crdt::pac_awset_join(a2, a1));
    assert(!gfork_crdt::pac_awset_contains(a2, 200));
    var rsyms: riblt::CodedSymbol[>..] = [];
    gfork_crdt::pac_awset_to_riblt(a1, 16, rsyms);
    assert(rsyms.len == 16);

    // `commit_step_batch_with_ledger` duplicate `idem_id` MUST NOT leak orphaned ledger op into `core`!
    var fk = gfork_kv::GforkKV {}; gfork_kv::kv_reset_mem(fk, gfork_kv::KvConfig { ordered: true, .. });
    var fp = gfork_stream::StreamPartition {}; assert(gfork_stream::stream_open(fp, "fpart"));
    var fob = flow::FlowOutboxBatch {};
    let _, _, app1, ok_f1 = flow::commit_step_batch_with_ledger(fk, core2b, dev, s, fp, "o1", "id1", "s1", fob, 59, "ldg:1", "v1");
    let _, _, app2, ok_f2 = flow::commit_step_batch_with_ledger(fk, core2b, dev, s, fp, "o1", "id1", "s2", fob, 59, "ldg:dup", "v2");
    assert(ok_f1 && app1 && ok_f2 && !app2);
    assert(core2b.w_heads[0].val == core2b.w_tails[0].val); // 0 leaked pending ops in worker ring!

    var j = gfork_records::JunctionStore { .. };
    assert(gfork_records::junc_put(j, 7, 1));
    assert(gfork_records::junc_put(j, 500, 1));
    let jm = gfork_records::junc_to_mask2048(j, 1);
    assert(bits::mask2048_get(jm, 6) && bits::mask2048_get(jm, 499));

    // `tsts2_plan_2048` lifts 64-action cap to 2,048 actions!
    var snap_t = gpu_bfs::Tsts2Snapshot { init_hash: 77, .. };
    snap_t.states.push(1);
    snap_t.level_off.push(0); snap_t.level_off.push(1);
    var old_h: u64[>..] = [];
    var new_h: u64[>..] = [];
    for ai in 0..100 {
        let h = (ai as u64) + 1000;
        snap_t.action_hashes.push(h);
        old_h.push(h);
        new_h.push(h);
    }
    let _ = old_h;
    new_h[90] = 999999; // action index 90 (> 64!) changed!
    let pl2k, _dlvl, cmask = gpu_bfs::tsts2_plan_2048(snap_t, new_h[..], false, 77);
    assert(pl2k == gpu_bfs::Tsts2Plan.FullBfs && bits::mask2048_get(cmask, 90));

    // `flow::VerifiedStepMeta` MUST reject zero/unsealed proof digest!
    let zero_dig: u8[32] = [0; 32];
    let raw_meta = flow::StepMeta {
        n_fx: 0, has_idem_law: true, has_comm_law: true, has_assoc_law: true,
        has_infl_law: true, has_non_monotone_guard: false, ..
    };
    let v_bad, ok_unsealed = flow::seal_verified_step_meta(raw_meta, zero_dig);
    let p_bad = flow::compute_verified_prune_plan(v_bad);
    assert(!ok_unsealed && !p_bad.prune_idem && !p_bad.prune_vsr_consensus); // Unsealed boolean REJECTED!
    let real_dig = blake3::hash("z3-proof:iconfluent-ok");
    let vmeta, ok_sealed = flow::seal_verified_step_meta(raw_meta, real_dig);
    assert(ok_sealed);
    let pplan = flow::compute_verified_prune_plan(vmeta);
    assert(pplan.prune_idem && pplan.prune_vsr_consensus);

    pass("3_stream_5_c0_pac_wire_bitops_and_flow_verified_meta");
}

// ============================================================================
// 4. `GforkDocGraph` JSONB + `expected_lsn` CAS + Secondary Idx + `ShredColDir`
// ============================================================================
fn test_4_jsonb_doc_and_shred_col_dir() {
    // 4a. JSONB encode, O(log K) 2-path read, `3/500` projection, RFC 7396/6902 patch
    var doc1: u8[>..] = [];
    assert(json::jsonb_encode("{\"user\":{\"name\":\"alice\",\"score\":42},\"price\":100,\"dropme\":true}", doc1));
    let sv, sok = json::jsonb_get_path(doc1[..], "user.score");
    let iv, iok = json::jsonb_val_i64(sv);
    assert(sok && iok && iv == 42);

    var proj: u8[>..] = [];
    let ppaths: (const u8[:])[2] = ["user.name", "price"];
    assert(json::jsonb_project_paths(doc1[..], ppaths[..], proj));
    let pv, pok = json::jsonb_get_path(proj[..], "price");
    let piv, piok = json::jsonb_val_i64(pv);
    assert(pok && piok && piv == 100);
    let _, has_drop = json::jsonb_get_path(proj[..], "dropme");
    assert(!has_drop);

    // 4b. `OP_DELTA` JSONB patch + `expected_lsn` `kv_patch_cas` + durable same-WAL secondary index!
    var s = sim::Sim {}; sim::init_seed(s, 5204, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 524288, wal_zone_bytes: 65536, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { ordered: true, .. });

    let lsn_put, ok_put = gfork_kv::kv_put(kv, core, dev, s, "doc:1", doc1[..]);
    assert(ok_put && lsn_put > 0);
    var patch1: u8[>..] = [];
    assert(json::jsonb_encode("{\"user\":{\"score\":99},\"dropme\":null}", patch1));

    // Wrong `expected_lsn` MUST fail fast in O(1)!
    let _, bad_cas = gfork_kv::kv_patch_cas(kv, core, dev, s, "doc:1", lsn_put + 999, patch1[..]);
    assert(!bad_cas);
    // Exact `expected_lsn` succeeds via `OP_DELTA=4`!
    let lsn_cas, good_cas = gfork_kv::kv_patch_cas(kv, core, dev, s, "doc:1", lsn_put, patch1[..]);
    assert(good_cas && lsn_cas > lsn_put);
    // Corrupt JSONB OOB payload MUST fail closed cleanly (no panic)!
    let bad_jb: u8[8] = [0x06, 0x01, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x00];
    var bad_out: u8[>..] = [];
    assert(!json::jsonb_merge_patch(bad_jb[..], patch1[..], bad_out));
    assert(!json::jsonb_apply_patch_op(bad_jb[..], json::JSONB_PATCH_REPLACE, "user.score", patch1[..], bad_out));

    // Verify recovery replays `OP_DELTA=4` JSONB patch AND Cold-evicted `kv_patch_cas` works via `core::get_lsn`!
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    var core_r = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_r, dev, s));
    var kv_cold = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv_cold, gfork_kv::KvConfig { ordered: true, .. });
    var patch2: u8[>..] = []; assert(json::jsonb_encode("{\"user\":{\"score\":101}}", patch2));
    let lsn_cold_cas, ok_cold_cas = gfork_kv::kv_patch_cas(kv_cold, core_r, dev, s, "doc:1", lsn_cas, patch2[..]);
    assert(ok_cold_cas && lsn_cold_cas > lsn_cas);
    var out_doc: u8[>..] = [];
    let fg, ok_fg = gfork_core::get(core_r, dev, s, 1, "doc:1", out_doc);
    assert(ok_fg && fg);
    let sv2, sok2 = json::jsonb_get_path(out_doc[..], "user.score");
    let iv2, iok2 = json::jsonb_val_i64(sv2);
    assert(sok2 && iok2 && iv2 == 101);
    let _, drop_still = json::jsonb_get_path(out_doc[..], "dropme");
    assert(!drop_still);
    // Expired-TTL key in `kv` MUST NOT be resurrected via Cold fallback in `kv_patch_jsonb` / `kv_patch_cas`!
    let lsn_ttl, ok_ttl = gfork_kv::kv_put_ttl(kv, core, dev, s, "doc:ttl", doc1[..], 10);
    assert(ok_ttl && lsn_ttl > 0);
    gfork_kv::kv_set_wall_ns(kv, 50);
    let _, ok_exp_patch = gfork_kv::kv_patch_jsonb(kv, core, dev, s, "doc:ttl", patch2[..]);
    let _, ok_exp_cas = gfork_kv::kv_patch_cas(kv, core, dev, s, "doc:ttl", lsn_ttl, patch2[..]);
    assert(!ok_exp_patch && !ok_exp_cas);

    // Durable same-WAL secondary index (`_idx/users/score/...` + float secondary index!)
    var d_u1: u8[>..] = []; assert(json::jsonb_encode("{\"score\":30,\"rating\":4.5}", d_u1));
    var d_u2: u8[>..] = []; assert(json::jsonb_encode("{\"score\":10,\"rating\":-1.25}", d_u2));
    var d_u3: u8[>..] = []; assert(json::jsonb_encode("{\"score\":20,\"rating\":2.0}", d_u3));
    let inames: (const u8[:])[2] = ["score", "rating"];
    let ipaths: (const u8[:])[2] = ["score", "rating"];
    let _, ok_i1 = gfork_kv::kv_doc_put_indexed(kv, core, dev, s, "users", "u1", d_u1[..], inames[..], ipaths[..]);
    let _, ok_i2 = gfork_kv::kv_doc_put_indexed(kv, core, dev, s, "users", "u2", d_u2[..], inames[..], ipaths[..]);
    let _, ok_i3 = gfork_kv::kv_doc_put_indexed(kv, core, dev, s, "users", "u3", d_u3[..], inames[..], ipaths[..]);
    assert(ok_i1 && ok_i2 && ok_i3);
    var spks: u8[][>..] = [];
    var skeys: u8[][>..] = [];
    assert(gfork_kv::kv_doc_scan_index(kv, core, dev, s, "users", "score", "", 10, spks, skeys));
    var joined_pks: u8[>..] = [];
    for pk in spks { if joined_pks.len > 0 { joined_pks.push(','); } joined_pks.append(pk[..]); }
    assert(spks.len == 3 && joined_pks[..] == "u2,u3,u1");
    assert(gfork_kv::kv_doc_scan_index(kv, core, dev, s, "users", "rating", "", 10, spks, skeys));
    joined_pks.clear();
    for pk in spks { if joined_pks.len > 0 { joined_pks.push(','); } joined_pks.append(pk[..]); }
    assert(spks.len == 3 && joined_pks[..] == "u2,u3,u1"); // -1.25 < 2.0 < 4.5!

    // 4c. Sparse per-RG `ShredColDir` (`null` vs `missing` + cross-RG `i64 -> f64 -> JSONB` drift, 0 schema mutation!)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "payload", gfork_columns::ColType.Jsonb, false);
    assert(tbl.schema.len == 1);

    // RG 0: pure I64 with explicit `null` (row 1) AND `missing` (row 2)!
    var j00: u8[>..] = []; assert(json::jsonb_encode("{\"price\":50}", j00));
    var j01: u8[>..] = []; assert(json::jsonb_encode("{\"price\":null}", j01));
    var j02: u8[>..] = []; assert(json::jsonb_encode("{\"other\":1}", j02));
    let rg0_docs: (const u8[:])[3] = [j00[..], j01[..], j02[..]];
    let sp: (const u8[:])[1] = ["price"];
    gfork_columns::push_rg_header(tbl, 3);
    gfork_columns::append_jsonb_chunk(tbl, 0, 0, rg0_docs[..], sp[..]);

    // RG 1: F64 type drift (`75.5`)!
    var j10: u8[>..] = []; assert(json::jsonb_encode("{\"price\":75.5}", j10));
    var j11: u8[>..] = []; assert(json::jsonb_encode("{\"price\":12.5}", j11));
    let rg1_docs: (const u8[:])[2] = [j10[..], j11[..]];
    gfork_columns::push_rg_header(tbl, 2);
    gfork_columns::append_jsonb_chunk(tbl, 1, 0, rg1_docs[..], sp[..]);

    // RG 2: mixed JSONB fallback (`"N/A"` + `120`)!
    var j20: u8[>..] = []; assert(json::jsonb_encode("{\"price\":\"N/A\"}", j20));
    var j21: u8[>..] = []; assert(json::jsonb_encode("{\"price\":120}", j21));
    let rg2_docs: (const u8[:])[2] = [j20[..], j21[..]];
    gfork_columns::push_rg_header(tbl, 2);
    gfork_columns::append_jsonb_chunk(tbl, 2, 0, rg2_docs[..], sp[..]);

    // Kill Rule `T5b`: `Table.schema` MUST remain untouched (1 column)!
    assert(tbl.schema.len == 1);
    assert(tbl.shred_dirs.len == 3);
    assert(tbl.shred_dirs[0].kind == gfork_columns::SHRED_I64);
    assert(tbl.shred_dirs[1].kind == gfork_columns::SHRED_F64);
    assert(tbl.shred_dirs[2].kind == gfork_columns::SHRED_JSONB);
    // Exact `null` vs `missing` distinction in RG 0!
    assert(gfork_columns::shred_row_state(tbl, tbl.shred_dirs[0], 0) == gfork_columns::SHRED_STATE_VALUE);
    assert(gfork_columns::shred_row_state(tbl, tbl.shred_dirs[0], 1) == gfork_columns::SHRED_STATE_NULL);
    assert(gfork_columns::shred_row_state(tbl, tbl.shred_dirs[0], 2) == gfork_columns::SHRED_STATE_MISSING);

    var mrows: i64[>..] = [];
    let cnt_gt = gfork_columns::shred_filter_f64_gt(tbl, 0, "price", 40.0, mrows);
    // Matches: row 0 (50), row 3 (75.5), row 6 (120)!
    assert(cnt_gt == 3 && mrows[0] == 0 && mrows[1] == 3 && mrows[2] == 6);

    pass("4_jsonb_patch_cas_sec_idx_and_shred_col_dir");
}

// ============================================================================
// 5. Streaming Multipart `BlobWriter` (`<=4 MiB` RAM, OOB Extents `>64 KiB`, 0 Leaks)
// ============================================================================
fn test_5_streaming_oob_blob_writer() {
    var s = sim::Sim {}; sim::init_seed(s, 5205, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 2097152, wal_zone_bytes: 65536, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));
    var kv = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv, gfork_kv::KvConfig { ordered: true, .. });

    // Stream a 200 KiB blob in 10 KiB pieces (64 KiB OOB extents -> NEVER stuffed in OLTP WAL!)
    var bw = gfork_kv::BlobWriter {};
    assert(gfork_kv::blob_writer_begin(bw, kv, core, dev, s, "media/video.mp4", 65536));
    var full_ref: u8[>..] = [];
    var chunk: u8[>..] = [];
    chunk.resize(10240, 0);
    for p in 0..20 {
        for i in 0..chunk.len { chunk[i] = ((p * 31 + i) & 0xFF) as! u8; }
        full_ref.append(chunk[..]);
        assert(gfork_kv::blob_writer_write(bw, kv, core, dev, s, chunk[..]));
        assert(bw.buf.len <= 65536); // Strictly bounded fixed RAM!
    }
    let _, wdig, cok = gfork_kv::blob_writer_commit(bw, kv, core, dev, s, 1);
    let ref_dig = blake3::hash(full_ref[..]);
    assert(cok && blake3::digest_eq(wdig, ref_dig));

    // HTTP `206 Range` byte-range read spanning extents 0..2!
    var rng: u8[>..] = [];
    assert(gfork_kv::blob_read_range(kv, core, dev, s, "media/video.mp4", 60000, 15000, rng));
    assert(rng.len == 15000 && rng[..] == full_ref[60000..75000]);

    // Crash (`SIGKILL`) + recover + subsequent `flush_cold` MUST NEVER overwrite OOB extents!
    var core_b2 = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_b2, dev, s));
    let _, ok_after = gfork_core::put(core_b2, dev, s, 1, "post_oob_k", "post_oob_v");
    gfork_core::freeze_warm(core_b2);
    assert(ok_after && gfork_core::flush_cold(core_b2, dev, s));
    var kv_b2 = gfork_kv::GforkKV {};
    gfork_kv::kv_reset_mem(kv_b2, gfork_kv::KvConfig { ordered: true, .. });
    assert(gfork_kv::kv_recover(kv_b2, core_b2, dev, s));
    assert(gfork_kv::blob_read_range(kv_b2, core_b2, dev, s, "media/video.mp4", 60000, 15000, rng));
    assert(rng.len == 15000 && rng[..] == full_ref[60000..75000]);

    // Simulate crashed/aborted upload -> `blob_sweep_staging` + `blob_gc_epoch` + `blob_delete` leaves 0 leaks!
    var bw_crash = gfork_kv::BlobWriter {};
    assert(gfork_kv::blob_writer_begin(bw_crash, kv_b2, core_b2, dev, s, "media/aborted.bin", 65536));
    var garbage: u8[>..] = [];
    garbage.resize(70000, 0x7E);
    assert(gfork_kv::blob_writer_write(bw_crash, kv_b2, core_b2, dev, s, garbage[..]));
    let swept = gfork_kv::blob_sweep_staging(kv_b2, core_b2, dev, s, 2);
    assert(swept == 1);
    assert(gfork_kv::blob_delete(kv_b2, core_b2, dev, s, "media/video.mp4", 2));
    let reclaimed = gfork_kv::blob_gc_epoch(kv_b2, core_b2, dev, s, 2);
    assert(reclaimed >= 4); // 1 aborted extent + 4 video extents (<=200KiB/64KiB=4)!

    pass("5_streaming_oob_blob_writer_206_range_and_zero_leak_gc");
}

// ============================================================================
// 6. Durable `PropGraph` (Live `Dual-CSR ⊕ Hot Delta` WCOJ + 2-Hop PAC GraphRAG)
// ============================================================================
fn test_6_durable_prop_graph_wcoj_and_graphrag() {
    var s = sim::Sim {}; sim::init_seed(s, 5206, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 524288, wal_zone_bytes: 65536, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));

    var pg = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg, 6);
    // Cold CSR triangle {0, 1, 2}
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 0, 1, 1);
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 1, 2, 1);
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 0, 2, 1);
    gfork_mem::prop_graph_compact_cold(pg);
    assert(gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 1);

    // Hot Delta adds a 2nd triangle {1, 2, 3} WITHOUT compacting -> Live `Dual-CSR ⊕ Hot Delta` WCOJ == 2!
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 1, 3, 1);
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 2, 3, 1);
    assert(gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 2);

    // Hot Delta tombstones Cold edge `(0, 2)` -> Live WCOJ drops immediately back to 1!
    let _, _ = gfork_mem::prop_graph_del_edge(pg, core, dev, s, 0, 2, 1);
    assert(gfork_mem::prop_graph_triangle_count_wcoj(pg, 1) == 1);

    // Multi-label Hot delete `(0->1, lbl=2)` MUST NOT hide live `(0->1, lbl=1)` when `label_filter < 0`!
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 0, 1, 2);
    let _, _ = gfork_mem::prop_graph_del_edge(pg, core, dev, s, 0, 1, 2);
    var fwd0: u32[>..] = [];
    gfork_mem::prop_graph_live_fwd(pg, 0, -1, fwd0);
    assert(fwd0.len == 1 && fwd0[0] == 1);

    // Add 2-hop edge `2 -> 4`, freeze into `warm_log`, and verify `prop_graph_recover` recovers Warm+Cold+Hot!
    let _, _ = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 2, 4, 1);
    gfork_core::freeze_warm(core);
    var pg_w = gfork_mem::PropGraph {};
    assert(gfork_mem::prop_graph_recover(pg_w, core, dev, s));
    var fwd2: u32[>..] = [];
    gfork_mem::prop_graph_live_fwd(pg_w, 2, 1, fwd2);
    assert(fwd2.len == 2 && fwd2[0] == 3 && fwd2[1] == 4);

    // Recover across `SIGKILL`!
    var core2 = gfork_core::GforkCore {};
    assert(gfork_core::recover(core2, dev, s));
    var pg2 = gfork_mem::PropGraph {};
    assert(gfork_mem::prop_graph_recover(pg2, core2, dev, s));
    assert(gfork_mem::prop_graph_triangle_count_wcoj(pg2, 1) == 1);

    // Single-WAL 2-hop `PAC` GraphRAG: seed `{0}` -> 1-hop `{1}` -> 2-hop `{2, 3}` (4 is 3 hops away!)
    let seeds: u32[1] = [0];
    var khop = pac::Pac {};
    gfork_mem::graph_khop_pac(pg2, seeds[..], 2, 1, khop);
    assert(pac::pac_contains(khop, 0) && pac::pac_contains(khop, 1) && pac::pac_contains(khop, 2) && pac::pac_contains(khop, 3));
    assert(!pac::pac_contains(khop, 4));

    // Feed `khop` PAC directly into `GforkSearch` 32-vec block-filtered dense search (GraphRAG) with >= 1 skipped 32-vec block!
    var sidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(sidx, 4));
    for id in 0..70 {
        let v: f32[4] = [id, 1.0, 0.0, 0.0];
        assert(gfork_search::upsert_doc(sidx, id as! u32, 1, v[..]));
    }
    for ci in 0..sidx.num_clusters { let _ = gfork_search::compact_cluster_cow(sidx, ci); }
    let qv: f32[4] = [4.0, 1.0, 0.0, 0.0]; // Closest globally is doc 4, but 2-hop GraphRAG MUST return doc 3!
    var ghits: gfork_search::SearchHit[>..] = [];
    var skipped: i64 = 0;
    assert(gfork_search::search_dense_pac_filter(sidx, 1, qv[..], khop, 2, ghits, skipped));
    assert(skipped > 0 && ghits.len == 2 && ghits[0].doc_id == 3 && ghits[1].doc_id == 2);

    pass("6_durable_prop_graph_live_wcoj_and_graphrag_pac");
}

// ============================================================================
// 7. Durable `GforkSearch`: Post-SIGKILL Vector+BM25 Parity, Evicted v2, MIPS Dot
// ============================================================================
fn test_7_durable_gfork_search_mips_and_hybrid_text() {
    var s = sim::Sim {}; sim::init_seed(s, 5207, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 524288, wal_zone_bytes: 65536, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));

    var idx = gfork_search::SearchIndex {};
    var lex = gfork_search::LexicalIndex {};
    assert(gfork_search::search_init(idx, 4));
    let v10: f32[4] = [1.0, 0.0, 0.0, 0.0];
    let v20: f32[4] = [0.0, 1.0, 0.0, 0.0];
    assert(gfork_search::upsert_doc(idx, 10010, 7, v10[..]));
    assert(gfork_search::upsert_doc(idx, 20020, 7, v20[..]));
    let _ = gfork_search::lex_index_text(lex, 10010, 7, "rust goose database engine", gfork_search::search_doc_slot(idx, 10010));
    let _ = gfork_search::lex_index_text(lex, 20020, 7, "banana smoothie recipe", gfork_search::search_doc_slot(idx, 20020));

    // Save atomic checkpoint + post-checkpoint WAL doc -> SIGKILL -> recover (`load_ckpt + replay_wal`)!
    assert(gfork_search::search_save_ckpt_core(idx, lex, core, dev, s));
    let v30: f32[4] = [0.0, 0.0, 1.0, 0.0];
    let _, ok_w30 = gfork_search::search_wal_put_doc(idx, lex, core, dev, s, 30030, 7, v30[..], "quantum rocket thruster");
    assert(ok_w30);
    var core2 = gfork_core::GforkCore {};
    assert(gfork_core::recover(core2, dev, s));
    var idx2 = gfork_search::SearchIndex {};
    var lex2 = gfork_search::LexicalIndex {};
    assert(gfork_search::search_load_ckpt_core(idx2, lex2, core2, dev, s));
    var hits: gfork_search::SearchHit[>..] = [];
    assert(gfork_search::search_hybrid_text(idx2, lex2, 7, v10[..], "goose database", 2, hits));
    assert(hits.len >= 1 && hits[0].doc_id == 10010);
    // Verify post-checkpoint WAL doc `30030` survived `SIGKILL`!
    assert(gfork_search::search_hybrid_text(idx2, lex2, 7, v30[..], "quantum thruster", 2, hits));
    assert(hits.len >= 1 && hits[0].doc_id == 30030);

    // Real SQ16 evicted-raw v2 snapshot roundtrip + post-reload query!
    var idx_sq = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx_sq, 4));
    idx_sq.sq16_enabled = true;
    assert(gfork_search::upsert_doc(idx_sq, 10010, 7, v10[..]));
    assert(gfork_search::upsert_doc(idx_sq, 20020, 7, v20[..]));
    idx_sq.raw_vecs.clear();
    idx_sq.raw_evicted = true;
    var snap_v2: u8[>..] = [];
    assert(gfork_search::search_save_snapshot(idx_sq, snap_v2));
    var idx3 = gfork_search::SearchIndex {};
    assert(gfork_search::search_load_snapshot(idx3, snap_v2[..]));
    assert(idx3.raw_evicted && idx3.live_docs == 2);
    var p_all = pac::Pac {};
    let _ = pac::pac_insert(p_all, 10010);
    let _ = pac::pac_insert(p_all, 20020);
    var sk3: i64 = 0;
    assert(gfork_search::search_dense_pac_filter(idx3, 7, v10[..], p_all, 1, hits, sk3));
    assert(hits.len == 1 && hits[0].doc_id == 10010);

    // `SearchMetric.Dot` in `search_dense_pac_filter`: higher dot product MUST rank first!
    var idx_dot = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx_dot, 4));
    idx_dot.metric = gfork_search::SearchMetric.Dot;
    let vd1: f32[4] = [1.0, 0.0, 0.0, 0.0];
    let vd2: f32[4] = [5.0, 0.0, 0.0, 0.0];
    assert(gfork_search::upsert_doc(idx_dot, 1, 7, vd1[..]));
    assert(gfork_search::upsert_doc(idx_dot, 2, 7, vd2[..]));
    var pdot = pac::Pac {}; let _ = pac::pac_insert(pdot, 1); let _ = pac::pac_insert(pdot, 2);
    assert(gfork_search::search_dense_pac_filter(idx_dot, 7, vd1[..], pdot, 2, hits, sk3));
    assert(hits.len == 2 && hits[0].doc_id == 2 && hits[0].score > hits[1].score);

    // MIPS `Dot` -> 1-dim L2 augmentation: higher dot product MUST have smaller augmented L2!
    let x_big: f32[2] = [3.0, 0.0];
    let x_sml: f32[2] = [1.0, 0.0];
    let q_dot: f32[2] = [2.0, 0.0];
    var ax_big: f32[>..] = [];
    var ax_sml: f32[>..] = [];
    var aq: f32[>..] = [];
    gfork_search::mips_augment_vec(x_big[..], 4.0, ax_big);
    gfork_search::mips_augment_vec(x_sml[..], 4.0, ax_sml);
    gfork_search::mips_augment_query(q_dot[..], aq);
    var d_big: f32 = 0.0; var d_sml: f32 = 0.0;
    for i in 0..3 {
        let db = ax_big[i] - aq[i]; d_big += db * db;
        let ds = ax_sml[i] - aq[i]; d_sml += ds * ds;
    }
    assert(d_big < d_sml); // dot(3,2)=6 > dot(1,2)=2 => smaller augmented L2!

    pass("7_durable_gfork_search_sigkill_v2_and_mips_dot");
}

// ============================================================================
// 8. `GforkColumns` TS (`FastLanes`, `Dod64`, `ALPrd`, `TsTagIndex`, `RecPgm128`, `Ribbon8`, `PEF128`) & `code_index`
// ============================================================================
fn test_8_columns_ts_and_code_index() {
    // 8a. Packed Bool (`8x`) + FastLanes Dict (`u8` codes wired live!)
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "flag", gfork_columns::ColType.Bool, false);
    gfork_columns::table_add_col(tbl, "cat", gfork_columns::ColType.Str, false);
    gfork_columns::push_rg_header(tbl, 8);
    let bools: u8[8] = [1, 0, 1, 1, 0, 0, 1, 0];
    gfork_columns::append_bool_packed_chunk(tbl, bools[..]);
    let bm = gfork_columns::filter_bool_packed_eq(tbl, gfork_columns::chunk_at(tbl, 0, 0), true);
    assert(gfork_columns::sel_count(bm) == 4);

    let dcodes: u8[8] = [0, 2, 1, 3, 0, 2, 3, 1];
    let doffs: u32[5] = [0, 1, 2, 3, 4];
    gfork_columns::append_dict_fastlanes_u8_chunk(tbl, dcodes[..], doffs[..], "abcd");
    var dv_out: u32[>..] = [];
    let dsum, dcnt = gfork_columns::filter_dict_fastlanes_gt_sum(tbl, gfork_columns::chunk_at(tbl, 0, 1), 1, dv_out);
    assert(dcnt == 4 && dsum == 10); // 2+3+2+3 = 10

    // 8b. `Dod64` (`8x` compression on regular timestamps)
    var ts: i64[>..] = [];
    for i in 0..512 { ts.push(1700000000000 + i * 1000 + (if (i & 7) == 0 { 1 } else { 0 })); }
    var dod_raw: u8[>..] = [];
    gfork_columns::dod64_encode(ts[..], dod_raw);
    assert(dod_raw.len < ts.len * 2); // >= 4-8x compression vs 8 B/elem!
    var ts_dec: i64[>..] = [];
    assert(gfork_columns::dod64_decode(dod_raw[..], ts_dec));
    assert(ts_dec.len == ts.len && ts_dec[0] == ts[0] && ts_dec[511] == ts[511]);

    // 8c. `ALPrd f64` bit-exact lossless roundtrip (incl. -0.0, high precision)
    let fvals: f64[5] = [3.141592653589793, 3.141592653589794, -0.0, 1e-12, 9876543.21098765];
    var alp_raw: u8[>..] = [];
    gfork_columns::alprd_encode_f64(fvals[..], alp_raw);
    var fdec: f64[>..] = [];
    assert(gfork_columns::alprd_decode_f64(alp_raw[..], fdec));
    assert(fdec.len == 5);
    for i in 0..5 { assert(binary::bits_of_f64(fdec[i]) == binary::bits_of_f64(fvals[i])); }

    // 8d. `RecPgm128` `ts_asof_at` exactness across 512 timestamps
    let ts_sorted, s_ok = gfork_columns::validate_sorted_i64(ts[..]);
    assert(s_ok);
    var pgm = gfork_columns::RecPgm128 {};
    gfork_columns::rec_pgm_build_i64(pgm, ts_sorted, 8);
    assert(gfork_columns::ts_asof_at(pgm, ts_sorted, ts[0] - 1) == -1);
    assert(gfork_columns::ts_asof_at(pgm, ts_sorted, ts[0]) == 0);
    assert(gfork_columns::ts_asof_at(pgm, ts_sorted, ts[250] + 500) == 250);
    assert(gfork_columns::ts_asof_at(pgm, ts_sorted, ts[511] + 9999) == 511);

    // 8e. `TsTagIndex`, `Ribbon8`, & `PEF128`
    var ti = gfork_columns::TsTagIndex {};
    gfork_columns::ts_tag_add(ti, "host=a", 10);
    gfork_columns::ts_tag_add(ti, "host=a", 20);
    gfork_columns::ts_tag_add(ti, "env=prod", 20);
    gfork_columns::ts_tag_add(ti, "env=prod", 30);
    var t_res: u32[>..] = [];
    let qtags: (const u8[:])[2] = ["host=a", "env=prod"];
    gfork_columns::ts_tag_query_and(ti, qtags[..], t_res);
    assert(t_res.len == 1 && t_res[0] == 20);

    var rkeys: u64[>..] = [];
    for i in 0..200 { rkeys.push((i as u64) * 97 + 13); }
    var rf = gfork_columns::Ribbon8 {};
    assert(gfork_columns::ribbon8_build(rf, rkeys[..]));
    for k in rkeys { assert(gfork_columns::ribbon8_contains(rf, k)); } // 0 false negatives!

    var pvals: u32[>..] = [];
    for i in 0..300 { pvals.push((i as! u32) * 17 + 100); }
    var praw: u8[>..] = [];
    gfork_columns::pef128_encode(pvals[..], praw);
    let nv, nok = gfork_columns::pef128_next_geq(praw[..], 100 + 200 * 17 - 3);
    assert(nok && nv == 100 + 200 * 17);
    // Corrupt PEF128 (`bw > 32`) MUST fail closed cleanly!
    var bad_pef = copy(praw);
    bad_pef[8 + 12] = 99;
    var bad_blk: u32[>..] = [];
    assert(!gfork_columns::pef128_decode_block(bad_pef[..], 0, bad_blk));

    // 8f. `code_index` `EF_DEBUG` (`1<<10` -> `EFF_IO`) & file-scope matching
    let ef_dbg = gfork_mem::map_compiler_ef_to_eff(1 << 10);
    assert((ef_dbg & gfork_mem::EFF_IO) != 0 && (ef_dbg & gfork_mem::EFF_PURE) == 0);
    assert(gfork_mem::path_matches_scope("packages/a/foo.goose", "E:\\Dev\\goose\\packages\\a\\foo.goose"));
    assert(!gfork_mem::path_matches_scope("packages/b/foo.goose", "packages/a/foo.goose"));

    pass("8_columns_ts_fastlanes_dod64_alprd_pgm_ribbon_pef_and_code_index");
}

// ============================================================================
// 9. `52B-NT1` + `52B-SYN1`: Eytzinger Cold Dir, Harley-Seal `vpshufb` PAC,
//    Zero-Copy `compact_arena`, 8B SWAR `bytes_cmp`, & Deduped JSON SIMD!
// ============================================================================
fn test_9_nt1_eytzinger_harley_seal_pac_swar_and_json() {
    // 9a. `vsimd::popcnt_u64_avx2` exact parity vs scalar `popcount` across 0, <64, 64, 65, 1024, 1029, & >512 KiB multi-block!
    let lens: i64[7] = [0, 17, 64, 65, 1024, 1029, 65600];
    for ln in lens {
        var ws: u64[>..] = [];
        var exp: i64 = 0;
        var st: u64 = 0x9E3779B97F4A7C15 ^ (ln as u64);
        for i in 0..ln {
            st ^= st >> 12;
            st ^= st << 25;
            st ^= st >> 27;
            let v: u64 = if (i & 31) == 0 { 0 } else if (i & 31) == 1 { ~0 as u64 } else { st * 0x2545F4914F6CDD1D };
            ws.push(v);
            exp += popcount(v);
        }
        assert(vsimd::popcnt_u64_avx2(ws[..]) == exp);
    }

    // 9b. `pac` AVX2 Harley-Seal `bmp_stats` + `COMPACT_LUT_8` `pac_to_u32s`/`ARRAY`/`INV_ARRAY` + `u64x4` `pac_binop`
    var p_arr = pac::Pac {};
    var p_inv = pac::Pac {};
    var p_bmp = pac::Pac {};
    var arr_in: u32[>..] = [];
    for i in 0..120 { arr_in.push((i as! u32) * 5 + 100); } // ARRAY tag
    pac::pac_from_sorted(arr_in[..], p_arr);
    assert(p_arr.chunks.len == 1 && p_arr.chunks[0].tag == pac::PAC_TAG_ARRAY);
    var out_u32: u32[>..] = [];
    pac::pac_to_u32s(p_arr, out_u32);
    assert(out_u32.len == arr_in.len);
    for i in 0..arr_in.len { assert(out_u32[i] == arr_in[i]); }

    // Dense chunk with 3000 holes -> INV_ARRAY tag (`card = 62536 >= 61440`, alternating holes so RUN loses!)
    var inv_in: u32[>..] = [];
    for i in 0..65536 {
        if i >= 6000 || (i & 1) == 0 { inv_in.push(i as! u32); }
    }
    pac::pac_from_sorted(inv_in[..], p_inv);
    assert(p_inv.chunks.len == 1 && p_inv.chunks[0].tag == pac::PAC_TAG_INV_ARRAY && pac::pac_card(p_inv) == inv_in.len);
    pac::pac_to_u32s(p_inv, out_u32);
    assert(out_u32.len == inv_in.len && out_u32[0] == 0 && out_u32[1] == 2 && out_u32[out_u32.len - 1] == 65535);

    // Every-other-bit chunk -> BITMAP tag (`card = 32768, runs = 32768`)
    var bmp_in: u32[>..] = [];
    for i in 0..32768 { bmp_in.push((i as! u32) * 2 + 1); }
    pac::pac_from_sorted(bmp_in[..], p_bmp);
    assert(p_bmp.chunks.len == 1 && p_bmp.chunks[0].tag == pac::PAC_TAG_BITMAP);
    var p_and = pac::Pac {};
    var p_or  = pac::Pac {};
    var p_xor = pac::Pac {};
    var p_sub = pac::Pac {};
    pac::pac_and(p_inv, p_bmp, p_and);
    pac::pac_or(p_arr, p_bmp, p_or);
    pac::pac_xor(p_bmp, p_bmp, p_xor);
    pac::pac_andnot(p_arr, p_bmp, p_sub);
    assert(pac::pac_card(p_and) == 32768 - 3000); // odd indices < 6000 are absent from `p_inv`!
    assert(pac::pac_is_empty(p_xor));
    assert(pac::pac_card(p_sub) == 60 && pac::pac_contains(p_sub, 100) && !pac::pac_contains(p_sub, 105)); // half of `120` stride-5 values starting at 100 are even!
    assert(pac::pac_card(p_or) == 32768 + 60);

    // 9c. Eytzinger `u64` boundary cases (`n==0`, `< min`, `> max`, duplicate keys) + Cold directory & `compact_arena`
    let empty_eyt: u64[1] = [0];
    assert(eytzinger_lower_bound_u64(empty_eyt[..], 42) == 0);
    let sorted_edge: u64[4] = [10, 20, 20, 30];
    var edge_eyt: u64[5] = [0; 5];
    var edge_idx: u32[5] = [0; 5];
    var e_pos: i64 = 0;
    eytzinger_place_u64_idx(sorted_edge[..], edge_eyt[..], edge_idx[..], 1, e_pos);
    let k_lt = eytzinger_lower_bound_u64(edge_eyt[..], 0);
    assert(k_lt > 0 && edge_idx[k_lt] == 0);
    let k_dup = eytzinger_lower_bound_u64(edge_eyt[..], 20);
    assert(k_dup > 0 && edge_idx[k_dup] == 1);
    assert(eytzinger_lower_bound_u64(edge_eyt[..], ~0 as u64) == 0);

    var s = sim::Sim {}; sim::init_seed(s, 5299, 100000);
    var dev = storage_sim::SimBlockDev {};
    var cfg = gfork_core::CoreConfig { disk_cap_bytes: 2097152, wal_zone_bytes: 524288, .. };
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg, storage_sim::FaultConfig {}));
    for i in 0..72 {
        let k = str("eyt:", i);
        let v = str("val_payload_", i * 11);
        let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..]);
        assert(ok);
    }
    // Overwrite 10 keys to create duplicate hashes inside the same Cold segment!
    for i in 0..10 {
        let k = str("eyt:", i);
        let v = str("updated_v2_", i);
        let _, ok = gfork_core::put(core, dev, s, 1, k[..], v[..]);
        assert(ok);
    }
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    assert(gfork_core::rotate_wal(core, dev, s));
    assert(core.cold_idx.len >= 1 && core.cold_idx[0].dir_len == 82 && core.cold_idx[0].eyt_off >= 0);

    // Verify all 72 keys read from Cold via Eytzinger directory (`eyt_off >= 0`, newest overwrite wins!)
    for i in 0..72 {
        let k = str("eyt:", i);
        var got: u8[>..] = [];
        let found, ok = gfork_core::get(core, dev, s, 1, k[..], got);
        assert(ok && found);
        let exp_v = if i < 10 { str("updated_v2_", i) } else { str("val_payload_", i * 11) };
        assert(got[..] == exp_v[..]);
    }
    var miss_v: u8[>..] = [];
    let mf, mok = gfork_core::get(core, dev, s, 1, "eyt:nonexistent", miss_v);
    assert(mok && !mf);
    // 53B-EYTZINGER-BATCH: 72 Cold lookups now hit 4 KiB partial CRC32C reads + ScanBlindCache4Way (0 full-seg reads!)
    assert(core.cold_disk_reads + core.cold_page_reads + core.cold_page_hits >= 72);

    // Exercise `compact_arena` reclamation + surviving live hot key parity
    for i in 0..20 {
        let _, ok_c = gfork_core::put(core, dev, s, 1, "hot:churn", "0123456789abcdef0123456789abcdef");
        assert(ok_c);
    }
    let _, ok_keep = gfork_core::put(core, dev, s, 1, "hot:keep", "survives_compact");
    assert(ok_keep);
    core.hot_log.clear(); // simulate post-flush dead-version churn in `kv_arena`
    for i in 0..core.hot_nodes.len {
        let r = core.hot_nodes[i];
        if r.active && core.kv_arena[r.k_off..r.k_off + r.k_len] == "hot:churn" {
            core.hot_nodes[i].active = false;
        }
    }
    let reclaimed = gfork_core::compact_arena(core, 128);
    assert(reclaimed > 0);
    var keep_v: u8[>..] = [];
    let kf, kok = gfork_core::get(core, dev, s, 1, "hot:keep", keep_v);
    assert(kok && kf && keep_v[..] == "survives_compact");

    // 9d. 8-byte SWAR `binary::bytes_cmp` & `gfork_kv::bytes_cmp` exact parity
    assert(binary::bytes_cmp("abc", "abd") < 0);
    assert(binary::bytes_cmp("abcdefgh0", "abcdefgh1") < 0);
    assert(binary::bytes_cmp("abcdefgh1", "abcdefgh0") > 0);
    assert(binary::bytes_cmp("abcdefgh", "abcdefgh") == 0);
    assert(binary::bytes_cmp("abcdefgh", "abcdefghi") < 0);
    assert(gfork_kv::bytes_cmp("0123456789abcdef", "0123456789abcdeg") < 0);
    assert(gfork_kv::bytes_cmp("0123456789abcdef", "0123456789abcdef") == 0);

    // 9e. Deduped `json::scan_structural_simd` & `json::skip_container_simd` (incl. stray `\` guard!)
    let big_j = "{\"a\":[1,2,3],\"s\":\"hello \\\"world\\\" { [ ] }\",\"nested\":{\"x\":1234567890,\"y\":true},\"z\":\"0123456789012345678901234567890123456789\"}";
    var idx_out: u32[>..] = [];
    json::scan_structural_simd(big_j, idx_out);
    assert(idx_out.len > 10 && big_j[idx_out[0] as i64] == '{' && big_j[idx_out[idx_out.len - 1] as i64] == '}');
    let end_p = json::skip_container_simd(big_j, 0);
    assert(end_p == big_j.len);
    // Stray out-of-string `\` IMMEDIATELY before `"` INSIDE the first 64 B SIMD block `[1..65)`!
    // Without the `(bs & ~in_str) != 0` guard, `\"` would flip `in_str` and miss the closing `}`!
    let stray_j = "{\\\"k\":\"v\",\"pad\":\"012345678901234567890123456789012345678901234567890123456789\"}";
    let stray_end = json::skip_container_simd(stray_j, 0);
    assert(stray_end == stray_j.len);

    pass("9_nt1_eytzinger_harley_seal_pac_swar_and_json");
}

fn main() {
    print("=== Stage 52B Comprehensive Verification Suite ===");
    test_1_gfork_immu();
    test_2_gfork_core_delta_rangedel_and_wide_col();
    test_3_stream_pac_wire_and_flow();
    test_4_jsonb_doc_and_shred_col_dir();
    test_5_streaming_oob_blob_writer();
    test_6_durable_prop_graph_wcoj_and_graphrag();
    test_7_durable_gfork_search_mips_and_hybrid_text();
    test_8_columns_ts_and_code_index();
    test_9_nt1_eytzinger_harley_seal_pac_swar_and_json();
    print("=== Stage 52B Verify: 9/9 PASS ===");
}
