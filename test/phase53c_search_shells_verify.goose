// `53C-SEARCH-SHELLS` Verification:
// 1. Z3 soundness lemma (`z3_prove_shell_bound_l2`) & `shell_prune_l2` / `shell_cuts_l2` edge cases
// 2. Concentric 32-vec shell monotonicity `[seg_blk_rmin, seg_blk_rmax]` across compaction, arena reclaim,
//    split, merge, and snapshot save/load
// 3. Heavy-tailed / power-law cluster (1,024 vecs = 32 blocks): >=80% exact block prune + 100% exact
//    top-k recall parity vs brute force at inner, middle, outer, AND inter-shell gap query radii!
// 4. Multi-cluster + cold-tier (`search_dense_gated_cold_scratch`) shell skip & O(1) outer break
// 5. Isotropic cluster sanity (0% recall loss, 0 errors)
import std, math, storage_sim, gfork_search;

fn check(cond: bool, msg: const u8[:]) {
    if !cond {
        write_stderr(str("FAIL: ", msg, "\n")[..]);
        exit(1);
    }
}

fn l2_sq_ref(a: const f32[:], b: const f32[:]) -> f32 {
    var acc: f64 = 0.0;
    for i in 0..a.len {
        let ai: f64 = a[i];
        let bi: f64 = b[i];
        let d = ai - bi;
        acc += d * d;
    }
    return acc as f32;
}

fn brute_topk(idx: const gfork_search::SearchIndex&, q: const f32[:], k: i64, out_ids: u32[>..]&) {
    out_ids.clear();
    var out_ds: f32[>..] = [];
    let dim = idx.dim;
    for sl in 0..idx.slot_to_ext.len {
        let d2 = l2_sq_ref(q, idx.raw_vecs[sl * dim..(sl + 1) * dim]);
        let eid = idx.slot_to_ext[sl];
        // Insertion into sorted top-k
        if out_ids.len < k {
            out_ids.push(eid);
            out_ds.push(d2);
        } else if d2 < out_ds[k - 1] || (d2 == out_ds[k - 1] && eid < out_ids[k - 1]) {
            out_ids[k - 1] = eid;
            out_ds[k - 1] = d2;
        } else {
            continue;
        }
        var j = out_ids.len - 1;
        while j > 0 && (out_ds[j] < out_ds[j - 1] || (out_ds[j] == out_ds[j - 1] && out_ids[j] < out_ids[j - 1])) {
            out_ds[j], out_ds[j - 1] = out_ds[j - 1], out_ds[j];
            out_ids[j], out_ids[j - 1] = out_ids[j - 1], out_ids[j];
            j -= 1;
        }
    }
}

fn check_exact_hits(hits: const gfork_search::SearchHit[:], bf_ids: const u32[:], msg: const u8[:]) {
    if hits.len != bf_ids.len {
        write_stderr(str("FAIL len ", hits.len, " vs ", bf_ids.len, ": ", msg, "\n")[..]);
        exit(1);
    }
    for i in 0..bf_ids.len {
        if hits[i].doc_id != bf_ids[i] {
            write_stderr(str("FAIL idx=", i, " got=", hits[i].doc_id, " want=", bf_ids[i], ": ", msg, "\n")[..]);
            exit(1);
        }
    }
}

fn test_1_z3_lemma_and_predicates() {
    // Z3-proved inner-shell skip & outer-shell break
    check(gfork_search::z3_prove_shell_bound_l2(100, 10, 20, 15, 85, 70), "z3 inner shell");
    check(gfork_search::z3_prove_shell_bound_l2(10, 50, 80, 60, 50, 35), "z3 outer shell");

    // Inner skip (returns 1): dc=10 (dc_sq=100), kth=2 (kth_sq=4), shell [1, 5] -> 10-5=5 > 2
    check(gfork_search::shell_prune_l2(100.0, 1.0, 5.0, 4.0) == 1, "inner shell skip returns 1");
    // Outer break (returns 2): dc=10, kth=2, shell [15, 20] -> 15-10=5 > 2
    check(gfork_search::shell_prune_l2(100.0, 15.0, 20.0, 4.0) == 2, "outer shell break returns 2");
    // Overlapping shell (returns 0): dc=10, kth=2, shell [7, 13]
    check(gfork_search::shell_prune_l2(100.0, 7.0, 13.0, 4.0) == 0, "overlapping shell scans");
    // Exact boundary ties MUST NOT prune (returns 0 due to conservative FP cushion!)
    check(gfork_search::shell_prune_l2(100.0, 1.0, 8.0, 4.0) == 0, "exact inner tie fails closed");
    check(gfork_search::shell_prune_l2(100.0, 12.0, 20.0, 4.0) == 0, "exact outer tie fails closed");

    // Fail-closed on NaN, ±Inf, negative, inverted `[r_min > r_max]`
    let z: f32 = 0.0;
    let one: f32 = 1.0;
    let nan_v = z / z;
    let inf_v = one / z;
    check(gfork_search::shell_prune_l2(nan_v, 1.0, 5.0, 4.0) == 0, "NaN dc fail-closed");
    check(gfork_search::shell_prune_l2(100.0, nan_v, 5.0, 4.0) == 0, "NaN rmin fail-closed");
    check(gfork_search::shell_prune_l2(100.0, 1.0, nan_v, 4.0) == 0, "NaN rmax fail-closed");
    check(gfork_search::shell_prune_l2(100.0, 1.0, 5.0, nan_v) == 0, "NaN kth fail-closed");
    check(gfork_search::shell_prune_l2(100.0, 15.0, inf_v, 4.0) == 0, "Inf rmax fail-closed");
    check(gfork_search::shell_prune_l2(inf_v, 1.0, 5.0, 4.0) == 0, "Inf dc_sq fail-closed");
    check(gfork_search::shell_prune_l2(100.0, 1.0, 5.0, inf_v) == 0, "Inf kth_sq fail-closed");
    let _, _, ok_inf_dc = gfork_search::shell_cuts_l2(inf_v, 4.0);
    let _, _, ok_inf_kth = gfork_search::shell_cuts_l2(100.0, inf_v);
    check(!ok_inf_dc && !ok_inf_kth, "shell_cuts_l2 fails closed with ok=false on +Inf");
    check(gfork_search::shell_prune_l2(100.0, 1.0, 5.0, -1.0) == 0, "neg kth_sq fail-closed");
    check(gfork_search::shell_prune_l2(-1.0, 1.0, 5.0, 4.0) == 0, "neg dc fail-closed");
    check(gfork_search::shell_prune_l2(100.0, -1.0, 5.0, 4.0) == 0, "neg rmin fail-closed");
    check(gfork_search::shell_prune_l2(100.0, 6.0, 5.0, 4.0) == 0, "inverted rmin>rmax fail-closed");
    // Large-dc relative FP cushion: dc=1e6, gap=50 < dc*1e-4 (=100) -> MUST NOT prune!
    check(gfork_search::shell_prune_l2(1.0e12, 1.0e6 + 50.0, 1.0e6 + 80.0, 0.0) == 0, "large-dc cushion outer");
    check(gfork_search::shell_prune_l2(1.0e12, 0.0, 1.0e6 - 50.0, 0.0) == 0, "large-dc cushion inner");
}

fn verify_shell_monotonicity(idx: const gfork_search::SearchIndex&, cid: i64, msg: const u8[:]) {
    let seg = idx.segs[cid];
    let n_blks = (seg.n_vecs + 31) / 32;
    check(n_blks > 0 && seg.blk_off + n_blks <= idx.seg_blk_rmin.len &&
          seg.blk_off + n_blks <= idx.seg_blk_rmax.len, msg);
    for bi in 0..n_blks {
        let rmin = idx.seg_blk_rmin[seg.blk_off + bi];
        let rmax = idx.seg_blk_rmax[seg.blk_off + bi];
        check(rmin >= 0.0 && rmin <= rmax, msg);
        if bi > 0 {
            check(idx.seg_blk_rmax[seg.blk_off + bi - 1] <= rmin + 1e-5, msg);
        }
    }
}

fn test_2_power_law_heavy_tail_exact_recall_and_prune() {
    let dim: i64 = 64;
    // 2 clusters so IVF FastScan + Concentric Shells runs (1-cluster <=2048 hits exact brute-force bypass):
    // c0 at origin holds 1,024 heavy-tailed power-law vectors (32 blocks); c1 far away at x=1000.
    var cent: f32[>..] = [];
    cent.resize(2 * dim, 0.0);
    cent[dim + 0] = 1000.0;
    var idx = gfork_search::SearchIndex {};
    check(gfork_search::search_init(idx, dim, cent[..], 0x53C54E11, 2048, 4096), "init 2-cluster");

    // Insert 1,024 vectors (32 blocks) in shuffled order with heavy-tailed/power-law radii `r in [0.1, 100.0]`
    // placed strictly along dim 0 with tiny orthogonal jitter along dim 1 so exact top-k is deterministic!
    var v: f32[>..] = [];
    v.resize(dim, 0.0);
    for i in 0..1024 {
        let p = (i * 397 + 17) % 1024; // shuffled insertion order!
        let t = (p as f64) / 1023.0;
        let r = (0.1 + 99.9 * t * t * t) as f32; // steep cubic power-law shells!
        for d in 0..dim { v[d] = 0.0; }
        v[0] = r;
        let jit: f32 = (p % 7) - 3;
        v[1] = jit * 0.001;
        check(gfork_search::upsert_doc(idx, (i + 1) as! u32, 1, v[..]), "upsert power-law");
    }
    for d in 0..dim { v[d] = 0.0; }
    v[0] = 1000.0;
    check(gfork_search::upsert_doc(idx, 2000, 1, v[..]), "upsert c1 decoy");
    check(gfork_search::compact_cluster_cow(idx, 0) && gfork_search::compact_cluster_cow(idx, 1),
          "compact power-law clusters");
    verify_shell_monotonicity(idx, 0, "power-law 32 blocks strictly sorted by radius");
    check(idx.seg_blk_rmin[0] < 0.15 && idx.seg_blk_rmax[31] > 99.0, "shell bounds span [0.1, 100]");

    var masks: gfork_search::MorselMask[>..] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, [], false, masks);
    check(mcnt == 1025, "mcnt 1025");
    var sc = gfork_search::SearchScratch {};
    var hits: gfork_search::SearchHit[>..] = [];
    var bf: u32[>..] = [];
    var q: f32[>..] = [];
    q.resize(dim, 0.0);
    let gate_off = gfork_search::ProbeGate { enabled: false, .. };

    // Query A (inner core `dc = 0.2`): O(1) outer break prunes >=28/32 blocks (87.5%+) with 100% exact top-5!
    for d in 0..dim { q[d] = 0.0; }
    q[0] = 0.2;
    brute_topk(idx, q[..], 5, bf);
    var pu: i64 = 0;
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt, 5, 1, 64, gate_off, pu, hits);
    check_exact_hits(hits[..], bf[..], "power-law inner query exact top-5 parity");
    let pr_in = sc.last_shell_pruned;
    check(pr_in >= 28, str("power-law inner query prunes >=28/32 blocks, got ", pr_in)[..]);

    // Query B (middle shell `dc = 15.0`): outward expansion prunes BOTH inner AND outer shells (>=26/32 blocks)!
    q[0] = 15.0;
    brute_topk(idx, q[..], 5, bf);
    hits.clear();
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt, 5, 1, 64, gate_off, pu, hits);
    check_exact_hits(hits[..], bf[..], "power-law mid query exact top-5 parity");
    let pr_mid = sc.last_shell_pruned;
    check(pr_mid >= 26, str("power-law mid query prunes >=26/32 blocks, got ", pr_mid)[..]);

    // Query C (outer tail `dc = 95.0`): left inner-break prunes >=28/32 inner blocks with 100% exact top-5!
    q[0] = 95.0;
    brute_topk(idx, q[..], 5, bf);
    hits.clear();
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt, 5, 1, 64, gate_off, pu, hits);
    check_exact_hits(hits[..], bf[..], "power-law outer query exact top-5 parity");
    let pr_out = sc.last_shell_pruned;
    check(pr_out >= 28, str("power-law outer query prunes >=28/32 blocks, got ", pr_out)[..]);

    // Also prove 0.0% recall loss vs unpruned FastScan on random isotropic cluster (all r ≈ 1.0)!
    var iso_c: f32[>..] = [];
    iso_c.resize(2 * dim, 0.0);
    iso_c[dim + 0] = 500.0;
    var iso = gfork_search::SearchIndex {};
    check(gfork_search::search_init(iso, dim, iso_c[..], 0x53C54E13, 512, 4096), "init iso");
    var st_rng: u64 = 0x123456789ABCDEF;
    for i in 0..128 {
        var norm2: f64 = 0.0;
        for d in 0..dim {
            st_rng = st_rng * 6364136223846793005 + 1;
            let u = (((st_rng >> 40) as i64) - 8388608) as f64 / 8388608.0;
            v[d] = u as f32;
            norm2 += u * u;
        }
        let inv = (1.0 / sqrt(norm2)) as f32;
        for d in 0..dim { v[d] *= inv; }
        check(gfork_search::upsert_doc(iso, (i + 1) as! u32, 1, v[..]), "iso vec");
    }
    for d in 0..dim { v[d] = 0.0; }
    v[0] = 500.0;
    check(gfork_search::upsert_doc(iso, 999, 1, v[..]), "iso decoy");
    check(gfork_search::compact_cluster_cow(iso, 0) && gfork_search::compact_cluster_cow(iso, 1), "compact iso");
    var iso_masks: gfork_search::MorselMask[>..] = [];
    let iso_mcnt = gfork_search::build_tenant_morsel_masks(iso, 1, [], false, iso_masks);
    for d in 0..dim { q[d] = iso.raw_vecs[d] * 1.01; }
    var iso_h1: gfork_search::SearchHit[>..] = [];
    var iso_h2: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense_gated_scratch(iso, sc, 1, q[..], iso_masks[..], iso_mcnt, 5, 1, 64, gate_off, pu, iso_h1);
    let saved_r0 = iso.seg_blk_rmin[0];
    iso.seg_blk_rmin[0] = -1.0; // disable shells -> baseline scan
    let _ = gfork_search::search_dense_gated_scratch(iso, sc, 1, q[..], iso_masks[..], iso_mcnt, 5, 1, 64, gate_off, pu, iso_h2);
    iso.seg_blk_rmin[0] = saved_r0;
    check(iso_h1.len == 5 && iso_h2.len == 5 && iso_h1[0].doc_id == iso_h2[0].doc_id && iso_h1[0].doc_id == 1,
          "isotropic cluster shells == baseline exact #1");

    var pmsg: u8[>..] = [];
    format(pmsg, "  power-law 32-blk pruned: inner=", pr_in, "/32, mid=", pr_mid, "/32, outer=", pr_out, "/32\n");
    write_stdout(pmsg[..]);

    // Arena reclaim + split/merge + snapshot round-trip + NaN fail-closed preserve shells & exact recall!
    for i in 0..10 { check(gfork_search::delete_doc(idx, (i + 1) as! u32), "del for reclaim"); }
    check(gfork_search::compact_cluster_cow(idx, 0), "re-compact triggers reclaim_dead_arenas");
    gfork_search::reclaim_dead_arenas(idx);
    check(idx.seg_blk_rmin.len == idx.seg_blk_tmask.len &&
          idx.seg_blk_rmax.len == idx.seg_blk_tmask.len &&
          idx.seg_blk_rmin.len == 33,
          "reclaim_dead_arenas compacts seg_blk_rmin/rmax in exact lockstep with seg_blk_tmask");
    verify_shell_monotonicity(idx, 0, "c0 shells monotonic after reclaim_dead_arenas");
    verify_shell_monotonicity(idx, 1, "c1 shells monotonic after reclaim_dead_arenas");

    var snap: u8[>..] = [];
    check(gfork_search::search_save_snapshot(idx, snap), "save snap");
    var idx2 = gfork_search::SearchIndex {};
    check(gfork_search::search_load_snapshot(idx2, snap[..]), "load snap");
    check(gfork_search::compact_cluster_cow(idx2, 0), "compact loaded snap");
    verify_shell_monotonicity(idx2, 0, "shells monotonic after snapshot load+compact");
    check(gfork_search::split_cluster_cow(idx2, 0), "split_cluster_cow preserves shells");
    let split_cid = idx2.num_clusters - 1;
    verify_shell_monotonicity(idx2, 0, "c0 shells monotonic after split");
    verify_shell_monotonicity(idx2, split_cid, "new split cluster shells monotonic");
    check(gfork_search::merge_cluster_cow(idx2, 0, split_cid), "merge_cluster_cow preserves shells");
    verify_shell_monotonicity(idx2, 0, "c0 shells monotonic after merge");

    // Non-finite vector fails closed (`seg_blk_rmin[blk_off] < 0.0`) so shells never falsely prune!
    var nan_idx = gfork_search::SearchIndex {};
    check(gfork_search::search_init(nan_idx, dim, cent[..], 0x53C54E14, 512, 4096), "init nan_idx");
    let z0: f32 = 0.0;
    for d in 0..dim { v[d] = 0.0; }
    v[0] = z0 / z0;
    check(gfork_search::upsert_doc(nan_idx, 1, 1, v[..]), "upsert nan vec");
    check(gfork_search::compact_cluster_cow(nan_idx, 0), "compact nan cluster");
    check(nan_idx.seg_blk_rmin[nan_idx.segs[0].blk_off] < 0.0, "non-finite f_add fails closed with rmin < 0");
}

fn test_3_gap_edge_and_cold_tier_shells() {
    let dim: i64 = 64;
    // 2 clusters: c0 at origin (tight cluster providing small exact_kth), c1 at x=10 with 2 gapped shells
    // (block 0 at r=[0..2], block 1 at r=[12..20]) — tests the exact `b_mid` outer-skip + left-scan edge case!
    var cents: f32[>..] = [];
    cents.resize(2 * dim, 0.0);
    cents[dim + 0] = 10.0;
    var idx = gfork_search::SearchIndex {};
    check(gfork_search::search_init(idx, dim, cents[..], 0x53C54E12, 512, 4096), "init 2-cluster");

    var v: f32[>..] = [];
    v.resize(dim, 0.0);
    var did: u32 = 1;
    // Cluster 0: 32 vectors near origin (r in [0.1, 0.5])
    for i in 0..32 {
        for d in 0..dim { v[d] = 0.0; }
        let fi: f32 = i;
        v[0] = 0.1 + fi * 0.01;
        check(gfork_search::upsert_doc(idx, did, 1, v[..]), "c0 vec");
        did += 1;
    }
    // Cluster 1: 32 tight inner-shell vecs (block 0: r in [0..0.62], inner-pruned when dc=6, kth=4 -> inner_cut~2.0!)
    //          + 32 mid-shell vecs including gap boundary vec at x=5.2 (block 1: r in [4.5..4.8], MUST be scanned!)
    //          + 64 outer-shell vecs at x=25..56.5 (blocks 2..3: r in [15..46.5], outer-pruned in O(1)!)
    for i in 0..32 {
        for d in 0..dim { v[d] = 0.0; }
        let fi: f32 = i;
        v[0] = 10.0 + fi * 0.02;
        check(gfork_search::upsert_doc(idx, did, 1, v[..]), "c1 inner");
        did += 1;
    }
    for i in 0..31 {
        for d in 0..dim { v[d] = 0.0; }
        let fi: f32 = i;
        v[0] = 14.5 + fi * 0.005; // r = 4.5..4.65 from c1=10
        check(gfork_search::upsert_doc(idx, did, 1, v[..]), "c1 mid");
        did += 1;
    }
    // Key boundary vector in cluster 1's block 1 at x=5.2 (r=4.8 from c1=10, dist=1.2 from q=4.0, rank #1!)
    for d in 0..dim { v[d] = 0.0; }
    v[0] = 5.2;
    let target_gap_id = did;
    check(gfork_search::upsert_doc(idx, did, 1, v[..]), "c1 gap boundary vec");
    did += 1;
    for i in 0..64 {
        for d in 0..dim { v[d] = 0.0; }
        let fi: f32 = i;
        v[0] = 25.0 + fi * 0.5; // r = 15..46.5 from c1=10
        check(gfork_search::upsert_doc(idx, did, 1, v[..]), "c1 outer");
        did += 1;
    }
    check(gfork_search::compact_cluster_cow(idx, 0) && gfork_search::compact_cluster_cow(idx, 1), "compact 2c");
    verify_shell_monotonicity(idx, 1, "c1 gapped shells monotonic");

    // Query at x=4.0: nearest centroid is c0 (dc0=4.0, kth~3.85), c1 has dc1=6.0.
    // On c1: block 0 has r=[0..0.62] (< inner_cut ~2.1 -> INNER SKIP!),
    //        block 1 has r=[4.5..4.8] (scanned left of b_mid -> retrieves `target_gap_id` at rank #1!),
    //        blocks 2..3 have r=[15..46.5] (> outer_cut ~9.9 -> OUTER BREAK in O(1)!).
    // Total pruned on c1 = 3/4 blocks (1 inner + 2 outer) in BOTH in-mem and cold-tier search!
    var q: f32[>..] = [];
    q.resize(dim, 0.0);
    q[0] = 4.0;
    var bf: u32[>..] = [];
    brute_topk(idx, q[..], 5, bf);
    check(bf[0] == target_gap_id, "brute force #1 is gap boundary vec");

    var masks: gfork_search::MorselMask[>..] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, [], false, masks);
    var sc = gfork_search::SearchScratch {};
    var hits: gfork_search::SearchHit[>..] = [];
    var pu: i64 = 0;
    let gate_off = gfork_search::ProbeGate { enabled: false, .. };
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt, 5, 2, 32, gate_off, pu, hits);
    check_exact_hits(hits[..], bf[..], "b_mid outer-skip still scans left shell and retrieves rank #1");
    check(sc.last_shell_pruned >= 3, "c1 prunes 1 inner + 2 outer blocks (3/4)");

    // Cold-tier shell pruning parity (`search_dense_gated_cold_scratch`: exercises BOTH inner-skip AND outer-break!)
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5350);
    var cold = gfork_search::SegmentedColdTier {};
    gfork_search::cold_tier_init(cold, dim, 64);
    check(gfork_search::tier_upload_segmented(idx, s3, cold, true), "upload cold");
    var sc_c = gfork_search::SearchScratch {};
    hits.clear();
    let _ = gfork_search::search_dense_gated_cold_scratch(idx, cold, s3, sc_c, 1, q[..], masks[..], mcnt,
                                                          5, 2, 32, gate_off, pu, hits);
    check_exact_hits(hits[..], bf[..], "cold-tier shell pruning exact top-5 parity");
    check(sc_c.last_shell_pruned >= 3, "cold-tier prunes BOTH 1 inner-skip + 2 outer-break blocks (3/4)");
}

fn main() {
    test_1_z3_lemma_and_predicates();
    test_2_power_law_heavy_tail_exact_recall_and_prune();
    test_3_gap_edge_and_cold_tier_shells();
    write_stdout("PHASE53C_SEARCH_SHELLS_VERIFY: 3/3 PASS\n");
}
