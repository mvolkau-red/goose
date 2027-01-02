// Stage 54B (`54B-SEARCH-DOT-PRUNE-TSEARCH-REUSE`) Verification Gate:
//   1. Hazard #1 killer: `sphere_prune_dot` sorts clusters DESC by exact `ub` (NEVER `q_dot_c`!),
//      preventing false early-break when a low-`q_dot_c` / high-`r_max` cluster holds the true #1 MIPS winner.
//   2. Clustered 16-cluster MIPS exact parity vs brute-force across compacted `segs`, hot `deltas`,
//      multi-tenant ACLs, deleted docs, and version-bumped updates (`>50%` pruned, `0%` recall loss).
//   3. Fail-closed MIPS bounds (`raw_evicted`, `NaN` query, `num_clusters == 1`, `<2%` selective mask).
//   4. Hazard #2 killer: `SearchScratch` epoch-guarded warm-start (`read_lsn`, `cow_splits`, `tenant_id`,
//      per-slot `live`/`version`/`mask`, exact distance recomputation for opposite query `q_opp`, 0 dup docs).
//   5. End-to-end `gfork_decide::tsearch_retrieve_grounded` 3-rollout reuse + Layer-3a ACL/grounding + CRC!
import std, test;
import gfork_search;
import gfork_decide;
import gfork_opt;

fn brute_dot_topk(idx: const gfork_search::SearchIndex&, tenant_id: u32,
                  query: const f32[:], masks: const gfork_search::MorselMask[:],
                  k: i64, out: gfork_search::SearchHit[>..]&) {
    out.clear();
    let dim = idx.dim;
    var qpad: f32[>..] = [];
    qpad.resize(dim, 0.0);
    let cp = min(query.len, idx.user_dim);
    for j in 0..cp { qpad[j] = query[j]; }
    var ids: u32[>..] = [];
    var negs: f32[>..] = [];
    for m in 0..masks.len {
        let base = m * gfork_search::MORSEL_DOCS;
        let mlen = masks[m].len;
        let nw = (mlen + 63) / 64;
        for w in 0..nw {
            var word = masks[m].words[w];
            while word != 0 {
                let bit = ctz(word);
                word &= word - 1;
                let off = w * 64 + bit;
                if off >= mlen { break; }
                let sl = base + off;
                if sl < idx.slot_to_ext.len && gfork_search::live_bm_get(idx.doc_live[..], sl) &&
                   idx.doc_tenant[sl] == tenant_id {
                    let dp = gfork_search::dot_f32(qpad[..], idx.raw_vecs[sl * dim..(sl + 1) * dim]);
                    gfork_search::dist_topm_insert(ids, negs, k, gfork_search::search_ext_id(idx, sl), -dp);
                }
            }
        }
    }
    for i in 0..ids.len {
        out.push(gfork_search::SearchHit { doc_id: ids[i], score: -negs[i] });
    }
}

fn hits_exact_eq(a: const gfork_search::SearchHit[:], b: const gfork_search::SearchHit[:]) -> bool {
    if a.len != b.len { return false; }
    for i in 0..a.len {
        if a[i].doc_id != b[i].doc_id { return false; }
        let d = a[i].score - b[i].score;
        if !(d > -1e-5 && d < 1e-5) { return false; }
    }
    return true;
}

fn hits_no_dups(a: const gfork_search::SearchHit[:]) -> bool {
    for i in 0..a.len {
        for j in (i + 1)..a.len {
            if a[i].doc_id == a[j].doc_id { return false; }
        }
    }
    return true;
}

fn main() {
    var t = test::begin();
    let udim: i64 = 64;
    let empty_attr: gfork_search::MorselMask[0] = [];

    // =========================================================================
    // 1. Hazard #1 Killer: Exact `ub` DESC Sort vs Buggy `q_dot_c` Sort
    // =========================================================================
    {
        // 4 clusters:
        //   C0: centroid [10, 0, ...]   (small r_max ~ 0.1, ub ~ 10.1)
        //   C1: centroid [5, 0, ...]    (small r_max ~ 0.1, ub ~ 5.1)
        //   C2: centroid [1, 30, ...]   (large r_max = 14.0 -> contains doc [15, 30, ...], TRUE #1 MIPS!)
        //   C3: centroid [-50, 0, ...]  (small r_max ~ 0.1, ub ~ -49.9 -> MUST be pruned!)
        // Note: q = [1, 0, ...]: q_dot_c(C1)=5 > q_dot_c(C2)=1, so sorting by q_dot_c visits C0, then C1
        // and early-breaks BEFORE C2, missing the true #1 winner at [15, 30, ...] in C2!
        var cents: f32[>..] = [];
        cents.resize(4 * udim, 0.0);
        cents[0 * udim] = 10.0;
        cents[1 * udim] = 5.0;
        cents[2 * udim] = 1.0;
        cents[2 * udim + 1] = 30.0;
        cents[3 * udim] = -50.0;

        var idx2 = gfork_search::SearchIndex { metric: gfork_search::SearchMetric.Dot, .. };
        assert(gfork_search::search_init(idx2, udim, cents[..], 0x54B02));
        idx2.metric = gfork_search::SearchMetric.Dot;

        var v: f32[64] = [0.0; 64];
        var did: u32 = 0;
        for i in 0..8 {
            v[0] = 10.0 + i * 0.01; v[1] = 0.0;
            assert(gfork_search::upsert_doc_metric(idx2, did, 1, v[..]));
            did += 1;
        }
        for i in 0..8 {
            v[0] = 5.0 + i * 0.01; v[1] = 0.0;
            assert(gfork_search::upsert_doc_metric(idx2, did, 1, v[..]));
            did += 1;
        }
        // True #1 MIPS winner routed into C2 (`q_dot_c(C2)=1 < q_dot_c(C1)=5`, but `ub(C2) ~ 15.0`!)
        let win_id = did;
        v[0] = 15.0; v[1] = 30.0;
        assert(gfork_search::upsert_doc_metric(idx2, did, 1, v[..]));
        did += 1;
        // 8 docs in C3 around [-50, 0, ...]
        for i in 0..8 {
            v[0] = -50.0 + i * 0.01; v[1] = 0.0;
            assert(gfork_search::upsert_doc_metric(idx2, did, 1, v[..]));
            did += 1;
        }
        for c in 0..4 { let _ = gfork_search::compact_cluster_cow(idx2, c); }
        // Confirm `win_id` really landed in C2 (`doc_cluster == 2`)!
        let win_sl = gfork_search::search_doc_slot(idx2, win_id);
        assert(win_sl >= 0 && idx2.doc_cluster[win_sl] == 2);

        var q: f32[64] = [0.0; 64];
        q[0] = 1.0;
        var masks: gfork_search::MorselMask[>..] = [];
        let mcnt = gfork_search::build_tenant_morsel_masks(idx2, 1, empty_attr[..], false, masks);
        var got: gfork_search::SearchHit[>..] = [];
        var want: gfork_search::SearchHit[>..] = [];
        var sc = gfork_search::SearchScratch {};
        let ok = gfork_search::search_dense_metric_scratch(idx2, sc, 1, q[..], masks[..], mcnt, 4, 4, 32, got);
        brute_dot_topk(idx2, 1, q[..], masks[..], 4, want);

        test::check(t, "Hazard #1: exact ub DESC sort finds C2 winner (dot=15) & prunes C1+C3 (2 clusters)",
                    ok && hits_exact_eq(got[..], want[..]) && got.len == 4 &&
                    got[0].doc_id == win_id && sc.last_sphere_pruned == 2,
                    str("ok=", ok, " top0=", if got.len > 0 { got[0].doc_id } else { 999 },
                        " win=", win_id, " pruned=", sc.last_sphere_pruned));
    }

    // =========================================================================
    // 2. 16-Cluster MIPS Exact Parity (Segs + Hot Deltas + Multi-Tenant + Updates/Deletes)
    // =========================================================================
    {
        let nc: i64 = 16;
        var cents: f32[>..] = [];
        cents.resize(nc * udim, 0.0);
        for c in 0..nc {
            // Orthogonal cluster axes in dims 0..15 with amplitude 12.0 -> tight clusters, high pruning!
            cents[c * udim + c] = 12.0;
        }
        var idx = gfork_search::SearchIndex { metric: gfork_search::SearchMetric.Dot, .. };
        assert(gfork_search::search_init(idx, udim, cents[..], 0x54B03));
        idx.metric = gfork_search::SearchMetric.Dot;

        var rng: u64 = 0x54B123456789ABCD;
        var v: f32[64] = [0.0; 64];
        for i in 0..512 {
            let c = i % nc;
            for j in 0..udim {
                rng = rng * 6364136223846793005 + 1442695040888963407;
                let u01 = (((rng >> 40) & 0xFFFF) as f32) / 65535.0;
                v[j] = (u01 - 0.5) * 0.4;
            }
            v[c] += 12.0;
            let tid: u32 = if (i % 5) == 0 { 2 } else { 1 };
            assert(gfork_search::upsert_doc_metric(idx, i as! u32, tid, v[..]));
        }
        // Compact even clusters into `segs`, leave odd clusters in `deltas` (tests BOTH Layer 1 & Layer 2!).
        for c in 0..nc {
            if (c & 1) == 0 { let _ = gfork_search::compact_cluster_cow(idx, c); }
        }
        // Delete 20 docs and update 16 docs (bumping `doc_version` so stale `seg_vers` MUST be skipped!).
        for d in 0..20 {
            let _ = gfork_search::delete_doc(idx, (d * 17) as! u32);
        }
        for u in 0..16 {
            let uid = (u * 32 + 2) as! u32; // lives in compacted even cluster `c = 2`!
            if (uid % 5) == 0 { continue; } // keep tenant-2 docs owned by tenant 2!
            for j in 0..udim { v[j] = 0.0; }
            v[u % nc] = 15.0;
            assert(gfork_search::upsert_doc_metric(idx, uid, 1, v[..]));
        }

        var masks1: gfork_search::MorselMask[>..] = [];
        let mcnt1 = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks1);
        var sc = gfork_search::SearchScratch {};
        var got: gfork_search::SearchHit[>..] = [];
        var want: gfork_search::SearchHit[>..] = [];
        var all_exact = true;
        var total_pruned: i64 = 0;
        for qi in 0..16 {
            var q: f32[64] = [0.0; 64];
            q[qi] = 1.0;
            q[(qi + 1) % nc] = 0.1;
            let ok = gfork_search::search_dense_metric_scratch(idx, sc, 1, q[..], masks1[..], mcnt1, 10, 16, 64, got);
            brute_dot_topk(idx, 1, q[..], masks1[..], 10, want);
            if !ok || !hits_exact_eq(got[..], want[..]) || !hits_no_dups(got[..]) {
                all_exact = false;
                break;
            }
            total_pruned += sc.last_sphere_pruned;
        }
        test::check(t, "16-cluster MIPS (segs+deltas+updates+deletes+multi-tenant) 100% exact parity & >70% clusters pruned",
                    all_exact && total_pruned >= 180,
                    str("exact=", all_exact, " pruned=", total_pruned, "/256"));

        // Fail-closed: NaN query, raw_evicted=true, tiny 1e-23 query (P0 #1), NaN doc vector (P0 #2),
        // num_clusters==1 fallback & <2% selective mask fallback!
        var q_nan: f32[64] = [0.0; 64];
        q_nan[0] = 0.0 / 0.0;
        let ok_nan = gfork_search::search_dense_metric_scratch(idx, sc, 1, q_nan[..], masks1[..], mcnt1, 4, 16, 32, got);
        let nan_pruned = sc.last_sphere_pruned;
        // <2% selective mask fallback (1 doc out of ~492 live docs)
        var sel_mask = gfork_search::morsel_empty(512);
        let sl_sel = gfork_search::search_doc_slot(idx, 1);
        assert(sl_sel >= 0);
        gfork_search::morsel_set(sel_mask, sl_sel);
        var sel_masks: gfork_search::MorselMask[1] = [sel_mask];
        var q_sel: f32[64] = [0.0; 64]; q_sel[1] = 1.0;
        let ok_sel = gfork_search::search_dense_metric_scratch(idx, sc, 1, q_sel[..], sel_masks[..], 1, 4, 16, 32, got);
        let sel_ok = ok_sel && sc.last_sphere_pruned == 0 && got.len == 1 && got[0].doc_id == 1;
        idx.raw_evicted = true;
        var q_ok: f32[64] = [0.0; 64];
        q_ok[0] = 1.0;
        let ok_ev = gfork_search::search_dense_metric_scratch(idx, sc, 1, q_ok[..], masks1[..], mcnt1, 4, 16, 32, got);
        test::check(t, "MIPS fails closed on raw_evicted=true, NaN query & <2% selective mask fallback",
                    ok_nan && nan_pruned == 0 && sel_ok && !ok_ev && got.len == 0,
                    str("ok_nan=", ok_nan, " nan_pruned=", nan_pruned, " sel_ok=", sel_ok, " ok_ev=", ok_ev));

        // P0 #1 + P0 #2 + single-cluster regressions:
        //   (a) Tiny `1e-23` query (`q[j]^2` underflows to 0 in f32, exact in f64) MUST NOT falsely prune C1!
        //       C0 = [4e18,4e18,4e18,4e18,0..], doc 10 = C0 (dot = 1.6e-4 >> 1e-5 slack);
        //       C1 = [0,0,0,0,1e19,0..], doc 11 = [5e18,5e18,5e18,5e18,1e19,0..] (strictly routed to C1, dot = 2.0e-4!).
        //   (b) `NaN` doc poisons `r_max = -1.0` so its cluster is NEVER falsely pruned!
        //   (c) `num_clusters == 1` falls back cleanly with exact parity & `last_sphere_pruned == 0`!
        var c_tiny: f32[>..] = [];
        c_tiny.resize(2 * udim, 0.0);
        for j in 0..4 { c_tiny[0 * udim + j] = 4.0e18; }
        c_tiny[1 * udim + 4] = 1.0e19;
        var idx_t = gfork_search::SearchIndex { metric: gfork_search::SearchMetric.Dot, .. };
        assert(gfork_search::search_init(idx_t, udim, c_tiny[..], 0x54B05));
        idx_t.metric = gfork_search::SearchMetric.Dot;
        var vt: f32[64] = [0.0; 64];
        for j in 0..4 { vt[j] = 4.0e18; }
        assert(gfork_search::upsert_doc_metric(idx_t, 10, 1, vt[..]));
        for j in 0..4 { vt[j] = 5.0e18; }
        vt[4] = 1.0e19;
        assert(gfork_search::upsert_doc_metric(idx_t, 11, 1, vt[..]));
        let _ = gfork_search::compact_cluster_cow(idx_t, 0);
        let _ = gfork_search::compact_cluster_cow(idx_t, 1);
        let sl10 = gfork_search::search_doc_slot(idx_t, 10);
        let sl11 = gfork_search::search_doc_slot(idx_t, 11);
        assert(sl10 >= 0 && idx_t.doc_cluster[sl10] == 0);
        assert(sl11 >= 0 && idx_t.doc_cluster[sl11] == 1);
        var mt: gfork_search::MorselMask[>..] = [];
        let mct = gfork_search::build_tenant_morsel_masks(idx_t, 1, empty_attr[..], false, mt);
        var q_tiny: f32[64] = [0.0; 64];
        for j in 0..4 { q_tiny[j] = 1.0e-23; }
        var got_t: gfork_search::SearchHit[>..] = [];
        var want_t: gfork_search::SearchHit[>..] = [];
        let ok_t = gfork_search::search_dense_metric_scratch(idx_t, sc, 1, q_tiny[..], mt[..], mct, 1, 2, 8, got_t);
        brute_dot_topk(idx_t, 1, q_tiny[..], mt[..], 1, want_t);

        // NaN doc vector poisons `cluster_r_max == -1.0` in BOTH delta and compacted seg!
        var v_nan_doc: f32[64] = [0.0; 64];
        v_nan_doc[0] = 0.0 / 0.0;
        assert(gfork_search::upsert_doc_metric(idx_t, 12, 1, v_nan_doc[..]));
        let nan_sl = gfork_search::search_doc_slot(idx_t, 12);
        let nan_cid = idx_t.doc_cluster[nan_sl] as i64;
        let rmax_delta_bad = gfork_search::cluster_r_max(idx_t, nan_cid) < 0.0;
        let _ = gfork_search::compact_cluster_cow(idx_t, nan_cid);
        let rmax_seg_bad = gfork_search::cluster_r_max(idx_t, nan_cid) < 0.0;

        // Single-cluster (`num_clusters == 1`) fallback check
        var c1: f32[64] = [0.0; 64];
        var idx1 = gfork_search::SearchIndex { metric: gfork_search::SearchMetric.Dot, .. };
        assert(gfork_search::search_init(idx1, udim, c1[..], 0x54B06));
        idx1.metric = gfork_search::SearchMetric.Dot;
        var v1: f32[64] = [0.0; 64]; v1[0] = 3.0;
        assert(gfork_search::upsert_doc_metric(idx1, 1, 1, v1[..]));
        v1[0] = 9.0;
        assert(gfork_search::upsert_doc_metric(idx1, 2, 1, v1[..]));
        var m1: gfork_search::MorselMask[>..] = [];
        let mc1 = gfork_search::build_tenant_morsel_masks(idx1, 1, empty_attr[..], false, m1);
        var q1_dot: f32[64] = [0.0; 64]; q1_dot[0] = 1.0;
        var got1: gfork_search::SearchHit[>..] = [];
        let ok1 = gfork_search::search_dense_metric_scratch(idx1, sc, 1, q1_dot[..], m1[..], mc1, 1, 1, 4, got1);
        test::check(t, "MIPS P0 regressions: 1e-23 query anti-underflow, NaN doc poisons r_max & 1-cluster fallback",
                    ok_t && got_t.len == 1 && got_t[0].doc_id == 11 && hits_exact_eq(got_t[..], want_t[..]) &&
                    rmax_delta_bad && rmax_seg_bad &&
                    ok1 && sc.last_sphere_pruned == 0 && got1.len == 1 && got1[0].doc_id == 2,
                    str("t_id=", if got_t.len > 0 { got_t[0].doc_id } else { 999 },
                        " r_d=", rmax_delta_bad, " r_s=", rmax_seg_bad, " ok1=", ok1));
    }

    // =========================================================================
    // 3. Hazard #2 Killer: `SearchScratch` Epoch-Guarded Warm-Start & `tsearch`
    // =========================================================================
    {
        let nc: i64 = 8;
        var cents: f32[>..] = [];
        cents.resize(nc * udim, 0.0);
        for c in 0..nc { cents[c * udim + c] = 10.0; }

        var idx = gfork_search::SearchIndex {};
        assert(gfork_search::search_init(idx, udim, cents[..], 0x54B04));
        var reg = gfork_decide::ChunkRegistry {};

        var rng: u64 = 0x75EA8C400054B;
        var v: f32[64] = [0.0; 64];
        for i in 0..1024 {
            let c = i % nc;
            // Varying shell radii across 4 concentric 32-vec blocks per cluster so `53C-SEARCH-SHELLS` prunes at `pi = 0`!
            let rad_scale = 0.05 + (((i / nc) % 16) as f32) * 0.20;
            for j in 0..udim {
                rng = rng * 6364136223846793005 + 1442695040888963407;
                let u01 = (((rng >> 40) & 0xFFFF) as f32) / 65535.0;
                v[j] = (u01 - 0.5) * rad_scale;
            }
            v[c] += 10.0;
            let tid: u32 = if (i % 5) == 0 { 2 } else { 1 }; // coprime to nc=8 so every cluster has tenant 1 & 2!
            assert(gfork_search::upsert_doc(idx, i as! u32, tid, v[..]));
            assert(gfork_decide::registry_upsert(reg, i as! u32, tid, 512));
        }
        for c in 0..nc { let _ = gfork_search::compact_cluster_cow(idx, c); }
        gfork_search::search_publish_lsn(idx, idx.read_lsn + 1);

        var masks1: gfork_search::MorselMask[>..] = [];
        let mcnt1 = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks1);
        var masks2: gfork_search::MorselMask[>..] = [];
        let mcnt2 = gfork_search::build_tenant_morsel_masks(idx, 2, empty_attr[..], false, masks2);

        var q0: f32[64] = [0.0; 64]; q0[0] = 10.0;
        var q1: f32[64] = [0.0; 64]; q1[0] = 10.02; q1[1] = 0.02;
        var q2: f32[64] = [0.0; 64]; q2[0] = 9.98; q2[2] = 0.02;
        var q_opp: f32[64] = [0.0; 64]; q_opp[7] = 10.0; // Opposite cluster 7!

        // 3a. Correlated rollout warm-start unlocks `pi = 0` shell pruning (`nprobe = 1`!) with exact parity & 0 dups,
        //     and handles `k` mismatch across rollouts (`k0=8 -> k1=4` and `k0=4 -> k1=8`) cleanly!
        var sc_warm = gfork_search::SearchScratch { enable_warm_start: true, .. };
        var sc_cold = gfork_search::SearchScratch {};
        let no_gate = gfork_search::ProbeGate {};
        var pu_w: i64 = 0; var pu_c: i64 = 0;
        var hw0: gfork_search::SearchHit[>..] = [];
        var hw1: gfork_search::SearchHit[>..] = [];
        var hc1: gfork_search::SearchHit[>..] = [];
        // Offset q0/q1 onto outer shell radius (~1.0) so `pi = 0` has shells to prune when warm-started!
        var q_sh0: f32[64] = [0.0; 64]; q_sh0[0] = 10.0;
        var q_sh1: f32[64] = [0.0; 64]; q_sh1[0] = 10.02; q_sh1[1] = 0.02;
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_sh0[..], masks1[..], mcnt1, 8, 1, 64, no_gate, pu_w, hw0);
        let seed_r0 = sc_warm.last_warm_seeded;
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_sh1[..], masks1[..], mcnt1, 8, 1, 64, no_gate, pu_w, hw1);
        let seed_r1 = sc_warm.last_warm_seeded;
        let warm_shells_p0 = sc_warm.last_shell_pruned;
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_cold, 1, q_sh1[..], masks1[..], mcnt1, 8, 1, 64, no_gate, pu_c, hc1);
        let cold_shells_p0 = sc_cold.last_shell_pruned;
        // k mismatch (`k0=8 -> k1=4`, then `k1=4 -> k2=8` where `<8` warm seeds cannot seed k=8 bound!)
        var hw_k4: gfork_search::SearchHit[>..] = [];
        var hc_k4: gfork_search::SearchHit[>..] = [];
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_sh1[..], masks1[..], mcnt1, 4, 8, 64, no_gate, pu_w, hw_k4);
        let seed_k4 = sc_warm.last_warm_seeded;
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_cold, 1, q_sh1[..], masks1[..], mcnt1, 4, 8, 64, no_gate, pu_c, hc_k4);
        var hw_k8: gfork_search::SearchHit[>..] = [];
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_sh1[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_w, hw_k8);
        let seed_k8_from_4 = sc_warm.last_warm_seeded;
        test::check(t, "warm-start unlocks pi=0 shell pruning (nprobe=1), handles k mismatch & exact parity",
                    seed_r0 == 0 && seed_r1 == 8 && warm_shells_p0 > 0 && warm_shells_p0 >= cold_shells_p0 &&
                    hits_exact_eq(hw1[..], hc1[..]) && hits_no_dups(hw1[..]) &&
                    seed_k4 == 4 && hits_exact_eq(hw_k4[..], hc_k4[..]) &&
                    seed_k8_from_4 == 0 && hw_k8.len == 8 && hits_no_dups(hw_k8[..]),
                    str("s0=", seed_r0, " s1=", seed_r1, " wsh=", warm_shells_p0, " csh=", cold_shells_p0,
                        " sk4=", seed_k4, " sk8=", seed_k8_from_4));

        // 3b. Opposite query `q_opp` MUST recompute exact distances (never reuse `q1`'s tight distance!).
        var hw_opp: gfork_search::SearchHit[>..] = [];
        var hc_opp: gfork_search::SearchHit[>..] = [];
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_opp[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_w, hw_opp);
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_cold, 1, q_opp[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_c, hc_opp);
        test::check(t, "warm-start recomputes exact distance for orthogonal q_opp (0% recall loss vs cold)",
                    hits_exact_eq(hw_opp[..], hc_opp[..]) && hits_no_dups(hw_opp[..]) && hw_opp.len == 8,
                    str("len_w=", hw_opp.len, " len_c=", hc_opp.len));

        // 3c. Epoch invalidation checks: `read_lsn`, `cow_splits`, and `tenant_id` MUST clear stale warm-start!
        gfork_search::search_publish_lsn(idx, idx.read_lsn + 1);
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q0[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_w, hw0);
        let seeded_after_lsn = sc_warm.last_warm_seeded;

        idx.cow_splits += 1;
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q0[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_w, hw0);
        let seeded_after_split = sc_warm.last_warm_seeded;

        var hw_t2: gfork_search::SearchHit[>..] = [];
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 2, q0[..], masks2[..], mcnt2, 8, 8, 64, no_gate, pu_w, hw_t2);
        let seeded_after_tenant = sc_warm.last_warm_seeded;
        var all_t2 = hw_t2.len == 8;
        for h in hw_t2 {
            let sl = gfork_search::search_doc_slot(idx, h.doc_id);
            if sl < 0 || idx.doc_tenant[sl] != 2 { all_t2 = false; break; }
        }
        test::check(t, "stale warm-start rejected fail-closed on read_lsn, cow_splits & tenant_id change",
                    seeded_after_lsn == 0 && seeded_after_split == 0 && seeded_after_tenant == 0 && all_t2,
                    str("lsn=", seeded_after_lsn, " split=", seeded_after_split,
                        " tid=", seeded_after_tenant, " all_t2=", all_t2));

        // 3d. Per-slot `live_bm_get` guard (non-vacuous: restore BOTH `read_lsn` AND `doc_version[del_sl]`
        //     so ONLY `live_bm_get` filters the deleted slot `del_sl`!).
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q0[..], masks1[..], mcnt1, 8, 8, 64, no_gate, pu_w, hw0);
        assert(hw0.len == 8);
        let del_id = hw0[0].doc_id;
        let del_sl = gfork_search::search_doc_slot(idx, del_id);
        assert(del_sl >= 0);
        let saved_lsn = idx.read_lsn;
        let saved_ver = idx.doc_version[del_sl];
        assert(gfork_search::delete_doc(idx, del_id));
        idx.read_lsn = saved_lsn;
        idx.doc_version[del_sl] = saved_ver; // isolate `live_bm_get` directly!
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q0[..], masks1[..], mcnt1, 6, 8, 64, no_gate, pu_w, hw1);
        var leaked_del = false;
        for h in hw1 { if h.doc_id == del_id { leaked_del = true; break; } }
        test::check(t, "per-slot live_bm_get guard filters deleted warm-start doc even if read_lsn & doc_version unchanged",
                    !leaked_del && sc_warm.last_warm_seeded == 6 && hw1.len == 6,
                    str("leaked=", leaked_del, " seeded=", sc_warm.last_warm_seeded));

        // 3e. Cross-cluster boundary seed: proves `warm_eval_ids` merge preserves a winning C0 seed
        //     when the next rollout probes only C1/C2 (`nprobe = 1` & `tsearch_retrieve_grounded` `nprobe = 2`)!
        let bnd_id: u32 = 2000;
        var v_bnd: f32[64] = [0.0; 64];
        v_bnd[0] = 6.0; v_bnd[1] = 5.5;
        assert(gfork_search::upsert_doc(idx, bnd_id, 1, v_bnd[..]));
        assert(gfork_decide::registry_upsert(reg, bnd_id, 1, 512));
        let bnd_sl = gfork_search::search_doc_slot(idx, bnd_id);
        assert(bnd_sl >= 0 && idx.doc_cluster[bnd_sl] == 0);
        let _ = gfork_search::compact_cluster_cow(idx, 0);
        gfork_search::search_publish_lsn(idx, idx.read_lsn + 1);
        let mcnt1b = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks1);

        var q_bnd: f32[64] = [0.0; 64]; q_bnd[0] = 6.0; q_bnd[1] = 5.5;
        var q_edge: f32[64] = [0.0; 64]; q_edge[0] = 5.4; q_edge[1] = 5.6; // closer to C1 than C0!
        var hw_b0: gfork_search::SearchHit[>..] = [];
        var hw_edge: gfork_search::SearchHit[>..] = [];
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_bnd[..], masks1[..], mcnt1b, 8, 1, 64, no_gate, pu_w, hw_b0);
        let _ = gfork_search::search_dense_gated_scratch(idx, sc_warm, 1, q_edge[..], masks1[..], mcnt1b, 8, 1, 64, no_gate, pu_w, hw_edge);
        test::check(t, "warm_eval_ids merge preserves winning C0 seed when nprobe=1 probes only C1",
                    hw_edge.len == 8 && hw_edge[0].doc_id == bnd_id && hits_no_dups(hw_edge[..]),
                    str("top0=", if hw_edge.len > 0 { hw_edge[0].doc_id } else { 999 }, " bnd=", bnd_id));

        // 3f. End-to-end `tsearch_retrieve_grounded` with 1 reused `SearchScratch` + Layer-3a ACL/grounding!
        //     `q_bnd` seeds `bnd_id` in rollout 0 (probing C0,C1); `q_r12 = [3.0, 5.0, 5.2, 0..]` probes ONLY C2,C1
        //     (`nprobe=2`), so ONLY `enable_warm_start: true` carries `bnd_id` to rank 0 across all 3 rollouts (`rrf > 0.04`)!
        gfork_decide::registry_revoke(reg, hw1[0].doc_id);
        var q_r12: f32[64] = [0.0; 64]; q_r12[0] = 3.0; q_r12[1] = 5.0; q_r12[2] = 5.2;
        var crc = gfork_opt::CrcCalibrator {};
        var ptrs: gfork_decide::GroundedPointer[>..] = [];
        let n_ptrs, esc = gfork_decide::tsearch_retrieve_grounded(
            idx, reg, 1, q_bnd[..], q_r12[..], q_r12[..], 5, crc, ptrs
        );
        var acl_ok = n_ptrs == 5 && esc && ptrs[0].chunk_id == bnd_id && ptrs[0].rrf_score > 0.04;
        for p in ptrs {
            if p.tenant_id != 1 || p.chunk_id == hw1[0].doc_id || p.byte_end == 0 {
                acl_ok = false;
                break;
            }
        }
        test::check(t, "tsearch_retrieve_grounded 3-rollout warm-start boosts cross-cluster seed (rrf>0.04) & enforces ACL/CRC",
                    acl_ok,
                    str("n_ptrs=", n_ptrs, " esc=", esc,
                        " top0=", if ptrs.len > 0 { ptrs[0].chunk_id } else { 999 },
                        " rrf0=", if ptrs.len > 0 { ptrs[0].rrf_score } else { 0.0 }));
    }

    let rc = test::finish(t, "phase54b_search_dot_tsearch_verify");
    if rc != 0 { exit(rc); }
}
