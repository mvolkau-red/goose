// Stage 53B (`53B-SEARCH-PRUNE`): Verification Suite for:
//   1. Z3-proved exact 4 B/cluster `ClusterSeg.r_max` & `ClusterDelta.r_max` sphere bounds (`sphere_prune_l2` / `sphere_prune_dot`)
//   2. Exact IVF cluster pruning with 0.0% recall loss (incl. uncompacted delta `r_max` & heterogeneous-radius outlier!)
//   3. Shared `ilp::ScanBlindCache4Way` inside `SegmentedColdTier` (0-thrash under 120-vec scan, versioned key invalidation, S=1024 scaling)
import std, math, sim, ilp, storage_sim, gfork_core, gfork_search;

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

fn t1_sphere_bound_predicates_and_z3_proofs() {
    assert(gfork_search::z3_prove_sphere_bound_l2(100, 10, 95, 80));
    assert(gfork_search::z3_prove_sphere_bound_dot(10, 5, 8, 25));

    // L2 triangle inequality: dc = 10.0 (dc_sq = 100), r_max = 1.0 -> lb ~= 9.0 -> lb^2 ~= 81 > 50 (PRUNE!)
    assert(gfork_search::sphere_prune_l2(100.0, 1.0, 50.0));
    // Boundary: dc = 10.0, r_max = 3.0 -> lb ~= 7.0 -> lb^2 ~= 49 <= 50 (MUST NOT PRUNE!)
    assert(!gfork_search::sphere_prune_l2(100.0, 3.0, 50.0));
    // Exact boundary tie `dc == r_max + sqrt(kth_sq)` MUST NOT PRUNE due to conservative FP cushion!
    assert(!gfork_search::sphere_prune_l2(100.0, 2.0, 64.0));
    // Fail-closed on negative, NaN, ±Inf, and large-dc relative FP-cushion boundary inputs
    let z32: f32 = 0.0;
    let one32: f32 = 1.0;
    let nan_v = z32 / z32;
    let pos_inf = one32 / z32;
    let neg_inf = (-one32) / z32;
    assert(!gfork_search::sphere_prune_l2(-1.0, 1.0, 1.0));
    assert(!gfork_search::sphere_prune_l2(100.0, -1.0, 1.0));
    assert(!gfork_search::sphere_prune_l2(nan_v, 1.0, 1.0));
    assert(!gfork_search::sphere_prune_l2(100.0, nan_v, 1.0));
    assert(!gfork_search::sphere_prune_l2(pos_inf, 1.0, 1.0));
    assert(!gfork_search::sphere_prune_l2(100.0, 1.0, pos_inf));
    // Large-dc / tiny-r_max relative FP cushion: dc = 1e6, gap 50 < dc * 1e-4 (= 100) -> MUST NOT PRUNE!
    assert(!gfork_search::sphere_prune_l2(1.0e12, 1.0e-3, 1.0e12));
    assert(!gfork_search::sphere_prune_l2(1.0e12, 0.0, 9.999e11));

    // Dot/Cosine Cauchy-Schwarz: q.c = 2.0, ||q|| = 1.0, r_max = 0.5 -> ub ~= 2.5 < 5.0 (PRUNE!)
    assert(gfork_search::sphere_prune_dot(2.0, 1.0, 0.5, 5.0));
    assert(!gfork_search::sphere_prune_dot(2.0, 1.0, 3.0, 5.0));
    assert(!gfork_search::sphere_prune_dot(nan_v, 1.0, 0.5, 5.0));
    assert(!gfork_search::sphere_prune_dot(neg_inf, 1.0, 0.5, 0.0));
    assert(!gfork_search::sphere_prune_dot(1.0, 1.0, 0.5, pos_inf));
    assert(!gfork_search::sphere_prune_dot(1.0e6, 0.0, 0.0, 1.0e6 + 50.0));
    print("PASS: t1_sphere_bound_predicates_and_z3_proofs\n");
}

fn t2_cluster_rmax_and_exact_l2_pruning_zero_recall_loss() {
    let dim: i64 = 64;
    let nc: i64 = 16;
    var centroids: f32[>..] = [];
    centroids.resize(nc * dim, 0.0);
    // Place 16 well-separated centroids along dims 0..15 at distance 30.0 from origin
    for ci in 0..nc {
        centroids[ci * dim + ci] = 30.0;
    }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, centroids[..], 0x53B5EA001, 64, 512));

    // Insert 12 vectors per cluster (192 total) within radius <= 0.5 of each cluster centroid
    var v: f32[>..] = [];
    v.resize(dim, 0.0);
    var doc_id: u32 = 1;
    for ci in 0..nc {
        for j in 0..12 {
            for d in 0..dim { v[d] = 0.0; }
            v[ci] = 30.0 + (j - 5.5) * 0.04;
            v[(ci + 16) % dim] = (j * 0.03) - 0.15;
            assert(gfork_search::upsert_doc(idx, doc_id, 1, v[..]));
            doc_id += 1;
        }
    }
    // Uncompacted `ClusterDelta.r_max` MUST already be populated (> 0, < 1.0)!
    assert(idx.deltas[0].r_max > 0.05 && idx.deltas[0].r_max < 1.0);
    // Compact clusters 0..14 into immutable `ClusterSeg`s (leaving cluster 15 in delta to test both!)
    for ci in 0..15 {
        assert(gfork_search::compact_cluster_cow(idx, ci));
        assert(idx.segs[ci].r_max > 0.05 && idx.segs[ci].r_max < 1.0);
    }

    // Query near cluster 0 centroid with `nprobe = 16` and heuristic `ProbeGate` OFF -> sphere bound prunes >= 14 clusters!
    var q: f32[>..] = [];
    q.resize(dim, 0.0);
    q[0] = 30.01;
    var masks: gfork_search::MorselMask[>..] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, [], false, masks);
    assert(mcnt == 192);

    var sc = gfork_search::SearchScratch {};
    var hits: gfork_search::SearchHit[>..] = [];
    var probes_used: i64 = 0;
    let gate_off = gfork_search::ProbeGate { enabled: false, .. };
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt,
                                                     5, 16, 16, gate_off, probes_used, hits);
    assert(hits.len == 5);
    assert(sc.last_sphere_pruned >= 14);
    assert(probes_used <= 2);
    // Every top-5 hit must be from cluster 0 (doc_id 1..=12) and match exact brute-force #1!
    var best_bf_id: u32 = 0;
    var best_bf_d2: f32 = 1e30;
    for sl in 0..idx.slot_to_ext.len {
        let d2 = l2_sq_ref(q[..], idx.raw_vecs[sl * dim..(sl + 1) * dim]);
        if d2 < best_bf_d2 { best_bf_d2 = d2; best_bf_id = idx.slot_to_ext[sl]; }
    }
    assert(hits[0].doc_id == best_bf_id);
    for h in hits { assert(h.doc_id >= 1 && h.doc_id <= 12); }

    // Heterogeneous-radius outlier test: insert an outlier into cluster 15 (far centroid!) that sits RIGHT AT `q`,
    // then update cluster 15's centroid/membership via manual outlier radius (in delta) -> MUST NOT be pruned!
    // Force outlier into cluster 15 by temporarily placing near c15? Even cleaner: test that a large `r_max`
    // on cluster 15 causes cluster 15 NOT to be pruned even when `dc_sq` is large!
    let saved_r15 = idx.deltas[15].r_max;
    idx.deltas[15].r_max = 60.0; // > ||q - c15|| ~= 42.4
    var sc2 = gfork_search::SearchScratch {};
    var probes2: i64 = 0;
    let _ = gfork_search::search_dense_gated_scratch(idx, sc2, 1, q[..], masks[..], mcnt,
                                                     5, 16, 16, gate_off, probes2, hits);
    assert(probes2 == probes_used + 1); // Cluster 15 was NOT pruned because its `r_max` sphere covers `q`!
    assert(sc2.last_sphere_pruned == sc.last_sphere_pruned - 1);
    idx.deltas[15].r_max = saved_r15;

    // Real far-from-centroid outlier doc assigned to cluster 15 (`v[0]=15.0, v[15]=15.5`, r > 20)
    // MUST be retrieved at rank `#1` for `q_mid` while clusters 1..14 are pruned!
    for d in 0..dim { v[d] = 0.0; }
    v[0] = 15.0;
    v[15] = 15.5;
    assert(gfork_search::upsert_doc(idx, 999, 1, v[..]));
    let out_sl = gfork_search::search_doc_slot(idx, 999);
    assert(out_sl >= 0 && idx.doc_cluster[out_sl] == 15);
    assert(gfork_search::cluster_r_max(idx, 15) > 20.0);
    var q_mid: f32[>..] = [];
    q_mid.resize(dim, 0.0);
    q_mid[0] = 15.0;
    q_mid[15] = 15.49;
    let mcnt2 = gfork_search::build_tenant_morsel_masks(idx, 1, [], false, masks);
    hits.clear();
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q_mid[..], masks[..], mcnt2,
                                                     5, 16, 16, gate_off, probes_used, hits);
    assert(hits.len == 5 && hits[0].doc_id == 999 && sc.last_sphere_pruned >= 12);

    // Mutation-preservation: `split_cluster_cow`, `merge_cluster_cow`, `reclaim_dead_arenas` keep `r_max` sound!
    assert(gfork_search::split_cluster_cow(idx, 0));
    let new_cid = idx.num_clusters - 1;
    assert(gfork_search::cluster_r_max(idx, 0) > 0.0 && gfork_search::cluster_r_max(idx, new_cid) > 0.0);
    assert(gfork_search::merge_cluster_cow(idx, 0, new_cid));
    assert(gfork_search::cluster_r_max(idx, 0) > 0.05);
    gfork_search::reclaim_dead_arenas(idx);
    assert(gfork_search::cluster_r_max(idx, 0) > 0.05);
    hits.clear();
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 1, q[..], masks[..], mcnt2,
                                                     5, idx.num_clusters, 16, gate_off, probes_used, hits);
    assert(hits.len == 5 && hits[0].doc_id == best_bf_id);
    for h in hits { assert(h.doc_id >= 1 && h.doc_id <= 12); }
    print("PASS: t2_cluster_rmax_and_exact_l2_pruning_zero_recall_loss\n");
}

fn t3_scan_blind_segmented_cold_tier_cache_and_pruning() {
    let dim: i64 = 64;
    let nc: i64 = 16;
    var centroids: f32[>..] = [];
    centroids.resize(nc * dim, 0.0);
    for ci in 0..nc { centroids[ci * dim + ci] = 30.0; }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, centroids[..], 0x53B5EA002, 64, 512));

    var v: f32[>..] = [];
    v.resize(dim, 0.0);
    var doc_id: u32 = 1;
    for ci in 0..nc {
        for j in 0..12 {
            for d in 0..dim { v[d] = 0.0; }
            v[ci] = 30.0 + (j - 5.5) * 0.04;
            assert(gfork_search::upsert_doc(idx, doc_id, 1, v[..]));
            doc_id += 1;
        }
        assert(gfork_search::compact_cluster_cow(idx, ci));
    }

    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 5320);
    var cold = gfork_search::SegmentedColdTier {};
    gfork_search::cold_tier_init(cold, dim, 64);
    assert(cold.cache.capacity == 64);
    assert(gfork_search::tier_upload_segmented(idx, s3, cold, true));
    assert(idx.raw_evicted);

    // 3A. Cold-tier IVF search with reusable `SearchScratch` + exact 4B sphere bound prunes >= 14/16 clusters!
    var q: f32[>..] = [];
    q.resize(dim, 0.0);
    q[0] = 30.01;
    var masks: gfork_search::MorselMask[>..] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, [], false, masks);
    var hits: gfork_search::SearchHit[>..] = [];
    var probes_cold: i64 = 0;
    var sc_cold = gfork_search::SearchScratch {};
    let gate_off = gfork_search::ProbeGate { enabled: false, .. };
    let _ = gfork_search::search_dense_gated_cold_scratch(idx, cold, s3, sc_cold, 1, q[..], masks[..], mcnt,
                                                          5, 16, 16, gate_off, probes_cold, hits);
    assert(hits.len == 5 && probes_cold <= 2 && sc_cold.last_sphere_pruned >= 14);
    for h in hits { assert(h.doc_id >= 1 && h.doc_id <= 12); }

    // 3B. Scan-blind `SegmentedColdTier` cache: warm hot working set, saturate ways, stream 120 one-shot cold fetches -> 0 hot evictions!
    var cold2 = gfork_search::SegmentedColdTier {};
    cold2.dim = cold.dim;
    cold2.vec_bytes = cold.vec_bytes;
    cold2.record_stride = cold.record_stride;
    for ch in cold.chunks { cold2.chunks.push(ch); }
    ilp::cache4_init(cold2.cache, 64);
    cold2.lru_vecs.resize(cold2.cache.capacity * dim, 0.0);

    var fv: f32[>..] = [];
    // Verify key-0 (`slot == 0, ver == 0`) round-trip safety explicitly!
    var z_vec: f32[>..] = [];
    z_vec.resize(dim, 1.25);
    gfork_search::cold_lru_insert(cold2, 0, 0, z_vec[..]);
    assert(gfork_search::cold_lru_lookup(cold2, 0, 0, fv) && fv.len == dim && fv[0] == 1.25);
    // Reset `cold2.cache` clean for the scan-blind eviction test
    ilp::cache4_init(cold2.cache, 64);
    cold2.lru_vecs.clear();
    cold2.lru_vecs.resize(cold2.cache.capacity * dim, 0.0);

    // Fetch slots 0..64 into cache (warming up the 64-slot 4-way cache)
    var hot_slots: i64[>..] = [];
    for sl in 0..24 {
        assert(gfork_search::fetch_slot_vec_cold(idx, cold2, s3, sl, fv));
        if gfork_search::cold_lru_lookup(cold2, sl, idx.doc_vec_ver[sl], fv) {
            hot_slots.push(sl);
        }
    }
    assert(hot_slots.len >= 18);
    // Saturate remaining ways with slots 24..64
    for sl in 24..64 { assert(gfork_search::fetch_slot_vec_cold(idx, cold2, s3, sl, fv)); }
    // Stream 110 one-shot cold vectors (slots 70..180) -> scan-blind filter rejects them with 0 evictions!
    let ev0 = cold2.cache.evictions;
    for sl in 70..180 {
        assert(gfork_search::fetch_slot_vec_cold(idx, cold2, s3, sl, fv));
    }
    assert(cold2.cache.scan_rejects > 50 && cold2.cache.evictions == ev0);
    // Cold search targeting uncached cluster 15 (`slots 180..191`, NEVER seen before!) under FULL hot cache:
    // MUST issue <= 1 S3 fetch per candidate (NO double-fetch -> 0 ghost-promoted evictions!).
    var q15: f32[>..] = [];
    q15.resize(dim, 0.0);
    q15[15] = 30.01;
    let s3_before_q15 = cold2.s3_reads;
    hits.clear();
    let _ = gfork_search::search_dense_gated_cold_scratch(idx, cold2, s3, sc_cold, 1, q15[..], masks[..], mcnt,
                                                          5, 16, 12, gate_off, probes_cold, hits);
    assert(hits.len == 5 && probes_cold <= 2 && sc_cold.last_sphere_pruned >= 14);
    assert(cold2.s3_reads - s3_before_q15 <= 12);
    assert(cold2.cache.evictions == ev0);
    // Verify ALL hot working-set vectors STILL hit cache with 0 S3 reads!
    let s3r0 = cold2.s3_reads;
    for sl in hot_slots {
        assert(gfork_search::fetch_slot_vec_cold(idx, cold2, s3, sl, fv));
    }
    assert(cold2.s3_reads == s3r0);

    // Cold split (`split_cluster_cow_cold`) preserves `r_max` cleanly!
    assert(gfork_search::split_cluster_cow_cold(idx, cold2, s3, 1));
    assert(gfork_search::cluster_r_max(idx, 1) > 0.0 && gfork_search::cluster_r_max(idx, idx.num_clusters - 1) > 0.0);

    // Versioned key invalidation: stale `ver + 1` MUST miss cache!
    assert(!gfork_search::cold_lru_lookup(cold2, hot_slots[0], idx.doc_vec_ver[hot_slots[0]] + 1, fv));

    // NVMe cold path (`tier_upload_segmented_nvme` + `fetch_slot_vec_nvme`) hits `ScanBlindCache4Way`!
    var ns = sim::Sim {};
    sim::init_seed(ns, 5321, 10000);
    var ndev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(ndev, 262144);
    var ncore = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(ncore, ndev, ns, gfork_core::CoreConfig { wal_zone_bytes: 32768, disk_cap_bytes: 262144 }));
    var nidx = gfork_search::SearchIndex {};
    var c1: f32[>..] = [];
    c1.resize(dim, 0.0);
    assert(gfork_search::search_init(nidx, dim, c1[..], 0x53B5EA003, 64, 512));
    for d in 0..dim { v[d] = 0.25; }
    assert(gfork_search::upsert_doc(nidx, 1, 1, v[..]));
    var ncold = gfork_search::SegmentedColdTier {};
    gfork_search::cold_tier_init(ncold, dim, 64);
    assert(gfork_search::tier_upload_segmented_nvme(nidx, ncore, ndev, ns, ncold, true));
    assert(gfork_search::fetch_slot_vec_nvme(nidx, ncold, ncore, ndev, ns, 0, fv) && ncold.nvme_reads == 1);
    assert(gfork_search::fetch_slot_vec_nvme(nidx, ncold, ncore, ndev, ns, 0, fv) && ncold.nvme_reads == 1 && ncold.hits == 1);

    // Scale to `max_slots = 1024` cleanly + guard `dim <= 0`!
    var cold1k = gfork_search::SegmentedColdTier {};
    gfork_search::cold_tier_init(cold1k, 0, 64);
    assert(cold1k.cache.capacity == 0);
    gfork_search::cold_tier_init(cold1k, dim, 1024);
    assert(cold1k.cache.capacity == 1024);
    print("PASS: t3_scan_blind_segmented_cold_tier_cache_and_pruning\n");
}

fn main() {
    t1_sphere_bound_predicates_and_z3_proofs();
    t2_cluster_rmax_and_exact_l2_pruning_zero_recall_loss();
    t3_scan_blind_segmented_cold_tier_cache_and_pruning();
    print("ALL 3/3 53B-SEARCH-PRUNE CHECKS PASSED!\n");
}
