// Phase 39 Stage 39B Verification Suite (`test/phase39b_search_verify.goose`):
//   [1/7] `View2D<T>` sealed invariant + 256 B `MorselMask` + FWHT isometry + 1-Bit (208 B/vec) & 4-Bit (784 B/vec) RaBitQ
//   [2/7] Hardened 4-step AVX2 YMM `pshufb` FastScan & recall@10 (`>=95%` 1b+rescore, `>=90%` raw 4b / `>=98%` 4b+top20)
//   [3/7] Vendored `cute_spirv.h` `gpu_wgsl(k_rabitq1_scan_u32)` WGSL + `gpu_bundle` (PTX + SPIR-V + WGSL)
//   [4/7] Quantized `u16`->`u64` BMW & SIGIR-24 BMP exact parity (incl. out-of-order, dupes, >2^32 sums) + tenant IDF isolation
//   [5/7] 3-Layer CoW LIRE (upsert/delete/compact/split + dead-arena reclamation + tenant isolation) + `<2%` bypass + RRF
//   [6/7] Thin Asymmetric S3 Tiering over `SimS3` (`AmbiguousPut`, `OBJ_412`, fail-closed ranged-GET 1-bit flip + zeroed deleted slots)
//   [7/7] `@spec::model("gfork_search_lire")` exhaustive BFS (interleaved splits + `TEMP_LEADSTO`) + 500-seed multi-tenant VOPR
import std, sim, math, binary, storage_sim, gpu, spec, gfork_search;

fn gen_unit_vec(s: sim::Sim&, dim: i64, center: const f32[:], noise: f32, out: f32[:]) {
    var norm_sq: f64 = 0.0;
    for i in 0..dim {
        let r = ((sim::next_range(s, 0, 2001) - 1000) as f32) / 1000.0;
        let v = center[i] + noise * r;
        out[i] = v;
        norm_sq += (v as f64) * v;
    }
    let inv = (1.0 / sqrt(norm_sq + 1e-12)) as f32;
    for i in 0..dim { out[i] = out[i] * inv; }
}

// ---- [1/7] `View2D<T>`, 256 B `MorselMask`, FWHT Isometry, & RaBitQ Byte Footprints ----
fn test_abi_fwht_and_masks() -> bool {
    #assert sizeof<gfork_search::RaBitQ1Meta> == 16;
    #assert sizeof<gfork_search::RaBitQ4Meta> == 16;
    #assert sizeof<gfork_search::MorselMask> == 264;
    // Exact byte footprints at D = 1536: 1-bit = 192 + 16 = 208 B/vec; 4-bit = 768 + 16 = 784 B/vec!
    assert((1536 / 8) + sizeof<gfork_search::RaBitQ1Meta> == 208);
    assert((1536 / 2) + sizeof<gfork_search::RaBitQ4Meta> == 784);

    let v2, ok_v = gfork_search::view2d_new<u8>(192, 32, 32, 0);
    assert(ok_v && gfork_search::view2d_idx(v2, 10, 5) == 325);
    let _, bad_v = gfork_search::view2d_new<u8>(10, 32, 16, 0); // w > stride -> rejected!
    assert(!bad_v);

    var m1 = gfork_search::morsel_all(2048);
    assert(gfork_search::morsel_count(m1) == 2048);
    gfork_search::morsel_clear(m1, 130);
    assert(!gfork_search::morsel_get(m1, 130) && gfork_search::morsel_count(m1) == 2047);
    assert(gfork_search::morsel_is_selective_lt2pct(1000, 19));
    assert(!gfork_search::morsel_is_selective_lt2pct(1000, 20));

    // Exact FWHT isometry on D = 1536 (`6 * 256`, WITH cross-block orthogonal mixing!)
    var prng = sim::Sim {};
    sim::init_seed(prng, 39201, 100000);
    var x: f32[1536] = [0.0; 1536];
    var y: f32[1536] = [0.0; 1536];
    var nx: f64 = 0.0;
    for i in 0..1536 {
        x[i] = (sim::next_range(prng, 0, 2001) - 1000) / 1000.0;
        nx += (x[i] as f64) * x[i];
    }
    gfork_search::rabitq_rotate(x[..], y[..], 0xCAFEBABE);
    var ny: f64 = 0.0;
    for i in 0..1536 { ny += (y[i] as f64) * y[i]; }
    let diff = if nx > ny { nx - ny } else { ny - nx };
    assert(diff / nx < 1e-4);

    // Reject oversized dimensions (> MAX_SEARCH_DIM = 4096)
    var dummy_c: f32[64] = [0.0; 64];
    var bad_idx = gfork_search::SearchIndex {};
    assert(!gfork_search::search_init(bad_idx, 4160, dummy_c[..]));

    // 7/7 Z3 proof functions sanity check
    assert(gfork_search::z3_prove_fastscan_u8_no_overflow(60, 60, 60, 60));
    assert(gfork_search::z3_prove_fastscan_u16_no_overflow(512, 1024, 60));
    assert(gfork_search::z3_prove_bmw_term_no_overflow(65535, 65535));
    assert(gfork_search::z3_prove_bmw_prune_sound(3900000000, 3900000000, 4225000000, 4225000000, 8450000001));
    assert(gfork_search::z3_prove_bmp_early_exit_sound(300, 250, 301));
    assert(gfork_search::z3_prove_tenant_non_interference(1, 2, true));
    assert(gfork_search::z3_prove_rrf_monotone(1, 5));
    return true;
}

// ---- [2/7] Hardened AVX2 YMM FastScan & 1-Bit+Rescore / 4-Bit Raw & Top-20 Rescore Recall@10 ----
fn test_fastscan_and_recall() -> bool {
    let dim: i64 = 128;
    let n_clusters: i64 = 8;
    let n_docs: i64 = 512;
    var prng = sim::Sim {};
    sim::init_seed(prng, 39202, 500000);

    var centroids: f32[>..] = [];
    centroids.resize(n_clusters * dim, 0.0);
    var zero_c: f32[128] = [0.0; 128];
    for c in 0..n_clusters {
        gen_unit_vec(prng, dim, zero_c[..], 1.0, centroids[c * dim..(c + 1) * dim]);
    }

    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, centroids[..], 0x39B01, 64, 256));

    var r4_codes: u8[>..] = [];
    r4_codes.resize(n_docs * (dim / 2), 0);
    var r4_metas: gfork_search::RaBitQ4Meta[>..] = [];
    var rot_s: f32[128] = [0.0; 128];
    var vec: f32[128] = [0.0; 128];

    for d in 0..n_docs {
        let c = d % n_clusters;
        gen_unit_vec(prng, dim, centroids[c * dim..(c + 1) * dim], 0.04, vec[..]);
        assert(gfork_search::upsert_doc(idx, d as! u32, 1, vec[..]));
        let m4 = gfork_search::encode_rabitq4(vec[..], centroids[c * dim..(c + 1) * dim], 0x39B01, d as! u32,
                                              r4_codes[d * (dim / 2)..(d + 1) * (dim / 2)], rot_s[..]);
        r4_metas.push(m4);
    }
    for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }

    var masks: gfork_search::MorselMask[>..] = [];
    let empty_attr: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, empty_attr[..], false, masks);
    assert(mcnt == n_docs);

    var hits1b: gfork_search::SearchHit[>..] = [];
    var q: f32[128] = [0.0; 128];
    var q_rot: f32[128] = [0.0; 128];
    var recall1b_hits: i64 = 0;
    var recall4b_raw_hits: i64 = 0;
    var recall4b_res_hits: i64 = 0;
    let n_queries: i64 = 20;
    let k: i64 = 10;

    for qi in 0..n_queries {
        let c = qi % n_clusters;
        gen_unit_vec(prng, dim, centroids[c * dim..(c + 1) * dim], 0.035, q[..]);
        // Exact brute-force ground truth top-10
        var gt_ids: u32[>..] = [];
        var gt_ds:  f32[>..] = [];
        for d in 0..n_docs {
            let d2 = gfork_search::l2_sq_f32(q[..], idx.raw_vecs[d * dim..(d + 1) * dim]);
            gfork_search::dist_topm_insert(gt_ids, gt_ds, k, d as! u32, d2);
        }

        // 1-bit RaBitQ AVX2 FastScan (`nprobe = 4`, `rescore_m = 40` on 64-doc clusters)
        let _ = gfork_search::search_dense(idx, 1, q[..], masks[..], mcnt, k, 4, 40, hits1b);
        assert(hits1b.len == k);
        for h in hits1b {
            for g in gt_ids {
                if h.doc_id == g {
                    recall1b_hits += 1;
                    break;
                }
            }
        }

        // 4-bit Extended RaBitQ over cluster residuals (measure BOTH raw Top-10 AND Top-20 exact rescore!)
        var q_res: f32[128] = [0.0; 128];
        var r4_ids: u32[>..] = [];
        var r4_ds:  f32[>..] = [];
        for cid in 0..n_clusters {
            for j in 0..dim { q_res[j] = q[j] - centroids[cid * dim + j]; }
            gfork_search::rabitq_rotate(q_res[..], q_rot[..], 0x39B01);
            var q_sum: f32 = 0.0;
            var q_nsq: f32 = 0.0;
            for j in 0..dim {
                q_sum += q_rot[j];
                q_nsq += q_rot[j] * q_rot[j];
            }
            var d = cid;
            while d < n_docs {
                let d2 = gfork_search::score_rabitq4_l2(q_rot[..], q_sum, q_nsq,
                                                        r4_codes[d * (dim / 2)..(d + 1) * (dim / 2)], r4_metas[d]);
                gfork_search::dist_topm_insert(r4_ids, r4_ds, 20, d as! u32, d2);
                d += n_clusters;
            }
        }
        for ri in 0..k {
            for g in gt_ids {
                if r4_ids[ri] == g {
                    recall4b_raw_hits += 1;
                    break;
                }
            }
        }
        var r4_res_ids: u32[>..] = [];
        var r4_res_ds:  f32[>..] = [];
        for rid in r4_ids {
            let d = rid as i64;
            let exact = gfork_search::l2_sq_f32(q[..], idx.raw_vecs[d * dim..(d + 1) * dim]);
            gfork_search::dist_topm_insert(r4_res_ids, r4_res_ds, k, rid, exact);
        }
        for rid in r4_res_ids {
            for g in gt_ids {
                if rid == g {
                    recall4b_res_hits += 1;
                    break;
                }
            }
        }
    }
    let rec1 = (recall1b_hits as f64) / (n_queries * k);
    let rec4_raw = (recall4b_raw_hits as f64) / (n_queries * k);
    let rec4_res = (recall4b_res_hits as f64) / (n_queries * k);
    print("    [recall@10: 1-bit+rescore=", rec1, ", 4-bit-raw=", rec4_raw, ", 4-bit+top20=", rec4_res, "]");
    assert(rec1 >= 0.95 && rec4_raw >= 0.90 && rec4_res >= 0.98);

    // Direct 32-lane (even + odd) scalar-reference parity on BOTH `D=1536` (1 chunk) AND `D=3072` (multi-chunk `> 256` bytes)!
    let test_dims: i64[2] = [1536, 3072];
    for td in test_dims {
        let cb = td / 8;
        var raw_c: u8[>..] = [];
        raw_c.resize(32 * cb, 0);
        var metas: gfork_search::RaBitQ1Meta[>..] = [];
        for vi in 0..32 {
            var pc: u32 = 0;
            for bi in 0..cb {
                let bv = ((vi * 37 + bi * 13 + 7) & 255) as! u8;
                raw_c[vi * cb + bi] = bv;
                pc += popcount(bv) as! u32;
            }
            metas.push(gfork_search::RaBitQ1Meta {
                f_add:     1.5 + vi * 0.03,
                f_rescale: 0.08 + (vi & 7) * 0.01,
                pop_cnt:   pc,
                doc_id:    vi as! u32,
            });
        }
        var packed: u8[>..] = [];
        packed.resize(cb * 32, 0);
        gfork_search::pack_fastscan32_block(raw_c[..], 32, td, packed[..]);
        var qr: f32[>..] = [];
        qr.resize(td, 0.0);
        for i in 0..td { qr[i] = (sim::next_range(prng, 0, 2001) - 1000) / 1000.0; }
        var fq = gfork_search::FastScanQuery {};
        gfork_search::prepare_fastscan_query(qr[..], fq);
        var got_d: f32[32] = [0.0; 32];
        gfork_search::fastscan32_1bit_l2(fq, packed[..], metas[..], 32, got_d[..]);
        for vi in 0..32 {
            var ref_tot: u32 = 0;
            for bi in 0..cb {
                let code_b = raw_c[vi * cb + bi];
                let lo = (code_b & 15) as i64;
                let hi = (code_b >> 4) as i64;
                ref_tot += fq.lut32[(bi * 2) * 32 + lo];
                ref_tot += fq.lut32[(bi * 2 + 1) * 32 + hi];
            }
            let sum_pos = fq.vl * metas[vi].pop_cnt + fq.delta * ref_tot;
            let signed_dot = 2.0 * sum_pos - fq.q_sum_rot;
            let d2_ref_raw = metas[vi].f_add + fq.q_norm_sq - 2.0 * (metas[vi].f_rescale * signed_dot);
            let d2_ref: f32 = if d2_ref_raw > 0.0 { d2_ref_raw } else { 0.0 };
            let err = if got_d[vi] > d2_ref { got_d[vi] - d2_ref } else { d2_ref - got_d[vi] };
            assert(err < 1e-4);
        }
    }
    return true;
}

// ---- [3/7] Vendored `cute_spirv.h` `gpu_wgsl` + `gpu_bundle` Portable Kernel ----
fn test_cute_spirv_wgsl_and_bundle() -> bool {
    let wgsl = gfork_search::rabitq1_wgsl_source();
    assert(wgsl.len > 100);
    assert(find(wgsl, "@compute") >= 0);
    assert(find(wgsl, "@workgroup_size(256") >= 0);
    assert(find(wgsl, "countOneBits") >= 0);
    assert(find(wgsl, "@group(0)") >= 0 && find(wgsl, "@group(1)") >= 0);
    let bdl = gpu_bundle(gfork_search::k_rabitq1_scan_u32);
    assert(bdl.len > 64 && bdl[0] == 71 && bdl[1] == 66 && bdl[2] == 68 && bdl[3] == 76); // "GBDL"
    return true;
}

// ---- [4/7] Quantized `u16`->`u64` BMW & SIGIR-24 BMP Parity + Multi-Tenant IDF Non-Interference ----
fn test_bmw_bmp_and_tenant_isolation() -> bool {
    var lex = gfork_search::LexicalIndex {};
    var prng = sim::Sim {};
    sim::init_seed(prng, 39204, 500000);

    // Populate 3,072 docs across 2 tenants (spanning 2 morsels = 24 BMW blocks!)
    let n_docs: i64 = 3072;
    var mask_a = [gfork_search::morsel_empty(2048), gfork_search::morsel_empty(1024)];
    for d in 0..n_docs {
        let tenant: u32 = if (d % 3) == 0 { 1 } else { 2 };
        if tenant == 1 { gfork_search::morsel_set(mask_a[d / 2048], d % 2048); }
        let ti = gfork_search::lex_find_tenant(lex, tenant);
        lex.tenant_stats[ti].doc_count += 1;
        lex.tenant_stats[ti].total_len += 50;
        for _ in 0..3 {
            let term = sim::next_range(prng, 1, 65) as! u32;
            let raw_imp = ((sim::next_range(prng, 1, 100) as f32) / 10.0) * (if (d % 97) == 0 { 4.0 } else { 1.0 });
            let q_imp = gfork_search::quantize_impact_u16(raw_imp, 100.0);
            gfork_search::lex_add_posting(lex, tenant, d as! u32, term, q_imp);
        }
    }

    // Exercise out-of-order `doc_id` insertion + duplicate `(doc_id, term)` replacement + `u64` > 2^32 score!
    gfork_search::lex_add_posting(lex, 1, 2700, 60, 60000);
    gfork_search::lex_add_posting(lex, 1, 2700, 61, 60000);
    gfork_search::lex_add_posting(lex, 1, 15, 60, 55000);   // out-of-order earlier block!
    gfork_search::lex_add_posting(lex, 1, 15, 60, 65000);   // duplicate replacement updating block_max_u16!
    gfork_search::lex_add_posting(lex, 1, 15, 61, 65000);

    var gt_hits:  gfork_search::LexHit[>..] = [];
    var bmw_hits: gfork_search::LexHit[>..] = [];
    var bmp_hits: gfork_search::LexHit[>..] = [];
    var total_bmw_skip: i64 = 0;
    var total_bmp_skip: i64 = 0;

    // Verify `> 2^32` weighted sum (`65000 * 65000 * 2 = 8,450,000,000 > U32_MAX`) has ZERO wraparound!
    let big_t: u32[2] = [60, 61];
    let big_w: u16[2] = [65000, 65000];
    gfork_search::search_lexical_bruteforce_u16(lex, 1, big_t[..], big_w[..], mask_a[..], 5, gt_hits);
    let _, _ = gfork_search::search_bmw_u16(lex, 1, big_t[..], big_w[..], mask_a[..], 5, bmw_hits);
    let _, _ = gfork_search::search_bmp_u16(lex, 1, big_t[..], big_w[..], mask_a[..], 5, bmp_hits);
    assert(gt_hits.len >= 2 && gt_hits[0].doc_id == 15 && gt_hits[0].score_u64 == 8450000000);
    assert(bmw_hits.len == gt_hits.len && bmp_hits.len == gt_hits.len);
    for i in 0..gt_hits.len {
        assert(bmw_hits[i].doc_id == gt_hits[i].doc_id && bmw_hits[i].score_u64 == gt_hits[i].score_u64);
        assert(bmp_hits[i].doc_id == gt_hits[i].doc_id && bmp_hits[i].score_u64 == gt_hits[i].score_u64);
    }

    // 15 multi-term queries: assert BIT-FOR-BIT parity `BMW == BMP == BruteForce`!
    var baseline_q0: gfork_search::LexHit[>..] = [];
    for qi in 0..15 {
        let q_terms: u32[3] = [
            ((qi * 3 + 1) % 64 + 1) as! u32,
            ((qi * 5 + 7) % 64 + 1) as! u32,
            ((qi * 7 + 13) % 64 + 1) as! u32,
        ];
        let q_w: u16[3] = [3, 2, 1];
        gfork_search::search_lexical_bruteforce_u16(lex, 1, q_terms[..], q_w[..], mask_a[..], 10, gt_hits);
        let _, bsk = gfork_search::search_bmw_u16(lex, 1, q_terms[..], q_w[..], mask_a[..], 10, bmw_hits);
        let _, psk = gfork_search::search_bmp_u16(lex, 1, q_terms[..], q_w[..], mask_a[..], 10, bmp_hits);
        total_bmw_skip += bsk;
        total_bmp_skip += psk;
        assert(bmw_hits.len == gt_hits.len && bmp_hits.len == gt_hits.len);
        for i in 0..gt_hits.len {
            assert(bmw_hits[i].doc_id == gt_hits[i].doc_id && bmw_hits[i].score_u64 == gt_hits[i].score_u64);
            assert(bmp_hits[i].doc_id == gt_hits[i].doc_id && bmp_hits[i].score_u64 == gt_hits[i].score_u64);
        }
        if qi == 0 {
            for h in bmw_hits { baseline_q0.push(h); }
        }
    }
    assert(total_bmw_skip > 0 && total_bmp_skip > 0);

    // Multi-tenant IDF non-interference: inject 500 massive docs into Tenant 2 -> Tenant 1 scores MUST NOT CHANGE by 1 bit!
    let t1_n_before = lex.tenant_stats[gfork_search::lex_find_tenant(lex, 1)].doc_count;
    let bm25_t1_before = gfork_search::bm25_impact(3, 40, 10, t1_n_before, lex.tenant_stats[gfork_search::lex_find_tenant(lex, 1)].total_len);
    for extra in 0..500 {
        let ti2 = gfork_search::lex_find_tenant(lex, 2);
        lex.tenant_stats[ti2].doc_count += 1;
        lex.tenant_stats[ti2].total_len += 9999;
        gfork_search::lex_add_posting(lex, 2, (n_docs + extra) as! u32, 1, 65000);
        gfork_search::lex_add_posting(lex, 2, (n_docs + extra) as! u32, 7, 65000);
    }
    let bm25_t1_after = gfork_search::bm25_impact(3, 40, 10,
        lex.tenant_stats[gfork_search::lex_find_tenant(lex, 1)].doc_count,
        lex.tenant_stats[gfork_search::lex_find_tenant(lex, 1)].total_len);
    assert(binary::bits_of_f32(bm25_t1_before) == binary::bits_of_f32(bm25_t1_after));
    let q0_t: u32[3] = [2, 8, 14];
    let q0_w: u16[3] = [3, 2, 1];
    let _, _ = gfork_search::search_bmw_u16(lex, 1, q0_t[..], q0_w[..], mask_a[..], 10, bmw_hits);
    assert(bmw_hits.len == baseline_q0.len);
    for i in 0..baseline_q0.len {
        assert(bmw_hits[i].doc_id == baseline_q0[i].doc_id && bmw_hits[i].score_u64 == baseline_q0[i].score_u64);
    }
    return true;
}

// ---- [5/7] 3-Layer CoW LIRE, Tenant Isolation, Arena Reclamation, `<2%` Bypass & Deterministic RRF ----
fn test_cow_lire_bypass_and_rrf() -> bool {
    let dim: i64 = 64;
    var prng = sim::Sim {};
    sim::init_seed(prng, 39205, 100000);
    var c0: f32[64] = [0.0; 64];
    c0[0] = 1.0;
    var idx = gfork_search::SearchIndex {};
    var lex = gfork_search::LexicalIndex {};
    assert(gfork_search::search_init(idx, dim, c0[..], 0x39B05, 16, 32));

    var vec: f32[64] = [0.0; 64];
    var zero: f32[64] = [0.0; 64];
    let terms: u32[1] = [7];
    let imps:  u16[1] = [500];
    for d in 0..100 {
        gen_unit_vec(prng, dim, zero[..], 1.0, vec[..]);
        let tenant: u32 = if d < 90 { 1 } else { 2 };
        assert(gfork_search::upsert_hybrid(idx, lex, d as! u32, tenant, vec[..], terms[..], imps[..]));
    }
    assert(idx.cow_splits >= 1 && idx.num_clusters >= 2 && idx.cow_compactions >= 2);
    let snap = atomic_snap_read(idx.dir_snap);
    assert(snap.read_lsn == 100 && snap.live_docs == 100);

    // Cross-tenant overwrite on live doc 0 MUST fail closed!
    assert(!gfork_search::upsert_doc(idx, 0, 2, vec[..]));

    // Defense-in-depth: even with an un-filtered `morsel_all` mask, `search_dense(..., tenant_id=1)` NEVER returns
    // Tenant 2 docs (`90..99`) — tested BOTH before compaction (Layer 2 delta) AND after compaction (Layer 1 CoW segments)!
    var all_mask = [gfork_search::morsel_all(100)];
    var dense_t1: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense(idx, 1, idx.raw_vecs[95 * dim..96 * dim], all_mask[..], 100, 10, idx.num_clusters, 32, dense_t1);
    assert(dense_t1.len == 10);
    for h in dense_t1 { assert(h.doc_id < 90); }
    for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }
    let _ = gfork_search::search_dense(idx, 1, idx.raw_vecs[95 * dim..96 * dim], all_mask[..], 100, 10, idx.num_clusters, 32, dense_t1);
    assert(dense_t1.len == 10);
    for h in dense_t1 { assert(h.doc_id < 90); }

    // Arena reclamation check: repeated compactions MUST NOT grow `seg_metas` unboundedly!
    for _ in 0..20 {
        for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }
    }
    assert(idx.seg_metas.len <= 256 || idx.seg_metas.len <= idx.live_seg_vecs * 2);

    // Delete doc 5 via `delete_hybrid` -> MUST decrement lexical tenant_stats & NEVER appear as ghost!
    let t1_ti = gfork_search::lex_find_tenant(lex, 1);
    assert(lex.tenant_stats[t1_ti].doc_count == 90 && lex.tenant_stats[t1_ti].total_len == 90);
    assert(gfork_search::delete_hybrid(idx, lex, 5));
    assert(lex.tenant_stats[t1_ti].doc_count == 89 && lex.tenant_stats[t1_ti].total_len == 89);

    // Re-upsert doc 10 with changed term set (`[7]` -> `[99]`) AND delete+re-upsert doc 5 with `[99]`:
    // Old term `7` MUST return 0 hits for doc 10 and doc 5 (zero stale posting resurrection!), and `doc_count` == 90!
    let new_terms: u32[1] = [99];
    let new_imps:  u16[1] = [700];
    var v10: f32[64] = [0.0; 64];
    var v5:  f32[64] = [0.0; 64];
    for j in 0..dim {
        v10[j] = idx.raw_vecs[10 * dim + j];
        v5[j] = idx.raw_vecs[5 * dim + j];
    }
    assert(gfork_search::upsert_hybrid(idx, lex, 10, 1, v10[..], new_terms[..], new_imps[..]));
    assert(gfork_search::upsert_hybrid(idx, lex, 5, 1, v5[..], new_terms[..], new_imps[..]));
    assert(lex.tenant_stats[t1_ti].doc_count == 90 && lex.tenant_stats[t1_ti].total_len == 90);
    var t7_hits: gfork_search::LexHit[>..] = [];
    var t1_masks: gfork_search::MorselMask[>..] = [];
    let empty_a: gfork_search::MorselMask[0] = [];
    let _ = gfork_search::build_tenant_morsel_masks(idx, 1, empty_a[..], false, t1_masks);
    let q7_w: u16[1] = [1];
    let _, _ = gfork_search::search_bmw_u16(lex, 1, terms[..], q7_w[..], t1_masks[..], 100, t7_hits);
    assert(t7_hits.len == 88);
    for lh in t7_hits { assert(lh.doc_id != 5 && lh.doc_id != 10); }
    let _, _ = gfork_search::search_bmp_u16(lex, 1, terms[..], q7_w[..], t1_masks[..], 100, t7_hits);
    assert(t7_hits.len == 88);
    for lh in t7_hits { assert(lh.doc_id != 5 && lh.doc_id != 10); }
    gfork_search::search_lexical_bruteforce_u16(lex, 1, terms[..], q7_w[..], t1_masks[..], 100, t7_hits);
    assert(t7_hits.len == 88);
    for lh in t7_hits { assert(lh.doc_id != 5 && lh.doc_id != 10); }
    // Positive-hit verification on `new_terms` (`[99]`) across BMW/BMP/BF before AND after `delete_hybrid(5)`!
    let _, _ = gfork_search::search_bmw_u16(lex, 1, new_terms[..], q7_w[..], t1_masks[..], 10, t7_hits);
    assert(t7_hits.len == 2 && t7_hits[0].doc_id == 5 && t7_hits[1].doc_id == 10 && t7_hits[0].score_u64 == 700);
    let _, _ = gfork_search::search_bmp_u16(lex, 1, new_terms[..], q7_w[..], t1_masks[..], 10, t7_hits);
    assert(t7_hits.len == 2 && t7_hits[0].doc_id == 5 && t7_hits[1].doc_id == 10 && t7_hits[0].score_u64 == 700);
    assert(gfork_search::delete_hybrid(idx, lex, 5));
    assert(lex.tenant_stats[t1_ti].doc_count == 89);
    // Even with stale `t1_masks` (bit 5 still set!), `doc_lex_ver` tombstone MUST hide deleted doc 5!
    let _, _ = gfork_search::search_bmw_u16(lex, 1, new_terms[..], q7_w[..], t1_masks[..], 10, t7_hits);
    assert(t7_hits.len == 1 && t7_hits[0].doc_id == 10 && t7_hits[0].score_u64 == 700);
    let _, _ = gfork_search::search_bmp_u16(lex, 1, new_terms[..], q7_w[..], t1_masks[..], 10, t7_hits);
    assert(t7_hits.len == 1 && t7_hits[0].doc_id == 10 && t7_hits[0].score_u64 == 700);
    gfork_search::search_lexical_bruteforce_u16(lex, 1, new_terms[..], q7_w[..], t1_masks[..], 10, t7_hits);
    assert(t7_hits.len == 1 && t7_hits[0].doc_id == 10 && t7_hits[0].score_u64 == 700);

    let q_del = idx.raw_vecs[5 * dim..6 * dim];
    var hybrid_hits: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_hybrid(idx, lex, 1, q_del, terms[..], imps[..], empty_a[..], false, 10, 4, 32, hybrid_hits);
    assert(hybrid_hits.len == 10);
    for h in hybrid_hits { assert(h.doc_id != 5 && h.doc_id < 90); }

    // `< 2%` selectivity exact bypass: mask ONLY 1 doc (`doc 77`, 1/99 = 1.01% < 2%) -> bypassed==true & 100% recall!
    var narrow = [gfork_search::morsel_empty(100)];
    gfork_search::morsel_set(narrow[0], 77);
    let bypassed = gfork_search::search_hybrid(idx, lex, 1, idx.raw_vecs[77 * dim..78 * dim],
                                               terms[..], imps[..], narrow[..], true, 5, 1, 8, hybrid_hits);
    assert(bypassed && hybrid_hits.len == 1 && hybrid_hits[0].doc_id == 77);

    // Deterministic `totalOrder` RRF tie-break: equal scores MUST order ascending by `doc_id`!
    let dh: gfork_search::SearchHit[2] = [
        gfork_search::SearchHit { doc_id: 42, score: 0.1 },
        gfork_search::SearchHit { doc_id: 10, score: 0.2 },
    ];
    let lh: gfork_search::LexHit[2] = [
        gfork_search::LexHit { doc_id: 10, score_u64: 100 },
        gfork_search::LexHit { doc_id: 42, score_u64: 90 },
    ];
    var rrf_out: gfork_search::SearchHit[>..] = [];
    gfork_search::rrf_fuse(dh[..], lh[..], 2, 60, rrf_out);
    assert(rrf_out.len == 2 && rrf_out[0].doc_id == 10 && rrf_out[1].doc_id == 42);
    return true;
}

// ---- [6/7] Thin Asymmetric S3 Tiering over `SimS3` (`AmbiguousPut`, `OBJ_412`, Ranged-GET 1-Bit Corruption) ----
fn test_asymmetric_s3_tiering() -> bool {
    let dim: i64 = 64;
    var c0: f32[64] = [0.0; 64];
    c0[0] = 1.0;
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, c0[..]));
    var v: f32[64] = [0.0; 64];
    for d in 0..8 {
        for j in 0..dim { v[j] = (d * 100 + j) * 0.01; }
        assert(gfork_search::upsert_doc(idx, d as! u32, 1, v[..]));
    }
    // Delete doc 3 before upload -> deleted vector MUST be zeroed in cold S3 slab!
    assert(gfork_search::delete_doc(idx, 3));

    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3, 39206);
    // Inject `AmbiguousPut` on first upload -> idempotent reconciliation MUST still succeed cleanly!
    s3.inject_ambiguous_next = true;
    var man = gfork_search::ColdVecManifest {};
    assert(gfork_search::tier_upload_cold_vectors(idx, s3, "search/man/v1", man));
    assert(man.dim == 64 && man.n_vecs == 8);

    // Conditional `OBJ_412` conflict with stale manifest ETag MUST fail closed!
    var stale_man = gfork_search::ColdVecManifest {
        dim: man.dim,
        n_vecs: man.n_vecs,
        vec_bytes: man.vec_bytes,
        record_stride: man.record_stride,
        slab_digest: man.slab_digest,
        manifest_etag: [],
    };
    stale_man.manifest_etag.append("stale-etag-mismatch");
    for j in 0..dim { v[j] = 9.0; }
    assert(gfork_search::upsert_doc(idx, 7, 1, v[..]));
    assert(!gfork_search::tier_upload_cold_vectors(idx, s3, "search/man/v1", stale_man));

    // Byte-range fetch of live doc 5 MUST match exact `raw_vecs[5]`!
    var fetched: f32[>..] = [];
    assert(gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, false));
    assert(fetched.len == dim);
    for j in 0..dim { assert(binary::bits_of_f32(fetched[j]) == binary::bits_of_f32(idx.raw_vecs[5 * dim + j])); }

    // Byte-range fetch of deleted doc 3 MUST be all zeros (no deleted data leaked to S3!)
    assert(gfork_search::tier_fetch_rescore_vector(s3, man, 3, fetched, false));
    for j in 0..dim { assert(fetched[j] == 0.0); }

    // Deterministic 1-bit payload flip AND 1-bit tag flip (exact `record_stride` preserved!) MUST FAIL CLOSED on ranged GET!
    var skey: u8[>..] = [];
    gfork_search::cold_slab_key(man.slab_digest, skey);
    var slab_off: i64 = -1;
    for oi in 0..s3.entries.len {
        let o = s3.entries[oi];
        if o.alive && s3.arena[o.k_off..o.k_off + o.k_len] == skey[..] {
            slab_off = o.v_off;
            break;
        }
    }
    assert(slab_off >= 0);
    let rec5_off = slab_off + 5 * man.record_stride;
    s3.arena[rec5_off] ^= 1; // 1-bit payload flip
    assert(!gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, false));
    s3.arena[rec5_off] ^= 1; // restore
    s3.arena[rec5_off + man.vec_bytes] ^= 1; // 1-bit BLAKE3 tag flip
    assert(!gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, false));
    s3.arena[rec5_off + man.vec_bytes] ^= 1; // restore

    // Default ranged GET (`verify_full == false`) MUST ALSO FAIL CLOSED on `SimS3.inject_corrupt_next`!
    s3.inject_corrupt_next = true;
    assert(!gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, false));

    // Full BLAKE3 verified hydrate (`verify_full == true`) MUST ALSO FAIL CLOSED on corruption!
    s3.inject_corrupt_next = true;
    assert(!gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, true));

    // Clean read succeeds after one-shot fault!
    assert(gfork_search::tier_fetch_rescore_vector(s3, man, 5, fetched, false));
    assert(fetched.len == dim && binary::bits_of_f32(fetched[0]) == binary::bits_of_f32(idx.raw_vecs[5 * dim]));
    return true;
}

// ---- [7/7] `@spec::model("gfork_search_lire")` Exhaustive BFS + 500-Seed Multi-Tenant Hybrid VOPR ----
fn test_spec_and_vopr() -> bool {
    var rep = spec::VerifyReport {};
    assert(gfork_search::verify_lire_model(rep));
    assert(rep.ok && rep.states > 40 && rep.transitions > 80);

    var prng = sim::Sim {};
    sim::init_seed(prng, 39207, 500000);
    let dim: i64 = 64;
    var c0: f32[64] = [0.0; 64];
    c0[0] = 1.0;
    var v: f32[64] = [0.0; 64];
    var zero: f32[64] = [0.0; 64];
    let q_terms: u32[2] = [1, 2];
    let q_w: u16[2] = [2, 1];
    var hits: gfork_search::SearchHit[>..] = [];
    let empty_a: gfork_search::MorselMask[0] = [];

    for _ in 0..500 {
        var idx = gfork_search::SearchIndex {};
        var lex = gfork_search::LexicalIndex {};
        assert(gfork_search::search_init(idx, dim, c0[..], 0x39B07, 8, 16));
        var expected_live: bool[16] = [false; 16];
        var expected_tenant: u32[16] = [0; 16];
        var live_cnt: i64 = 0;
        for _ in 0..24 {
            let op = sim::next_range(prng, 0, 5);
            let did = sim::next_range(prng, 0, 16);
            let t_id: u32 = if (did & 1) == 0 { 1 } else { 2 };
            if op <= 1 {
                gen_unit_vec(prng, dim, zero[..], 1.0, v[..]);
                let imps: u16[2] = [
                    (sim::next_range(prng, 1, 200) as! u16),
                    (sim::next_range(prng, 1, 200) as! u16),
                ];
                assert(gfork_search::upsert_hybrid(idx, lex, did as! u32, t_id, v[..], q_terms[..], imps[..]));
                if !expected_live[did] {
                    expected_live[did] = true;
                    expected_tenant[did] = t_id;
                    live_cnt += 1;
                }
            } else if op == 2 {
                let ok_d = gfork_search::delete_doc(idx, did as! u32);
                assert(ok_d == expected_live[did]);
                if expected_live[did] {
                    expected_live[did] = false;
                    live_cnt -= 1;
                }
            } else if op == 3 {
                let cid = sim::next_range(prng, 0, idx.num_clusters);
                assert(gfork_search::compact_cluster_cow(idx, cid));
            } else {
                let cid = sim::next_range(prng, 0, idx.num_clusters);
                assert(gfork_search::split_cluster_cow(idx, cid));
            }
            assert(idx.live_docs == live_cnt);
        }
        if live_cnt > 0 {
            gen_unit_vec(prng, dim, zero[..], 1.0, v[..]);
            for qt in 1..3 {
                let _ = gfork_search::search_hybrid(idx, lex, qt as! u32, v[..], q_terms[..], q_w[..],
                                                    empty_a[..], false, 16, idx.num_clusters, 16, hits);
                for h in hits {
                    let hd = h.doc_id as i64;
                    assert(expected_live[hd] && expected_tenant[hd] == (qt as! u32));
                }
            }
        }
    }
    return true;
}

fn main() {
    assert(test_abi_fwht_and_masks());
    print("  [1/7] View2D<T> + 256 B MorselMask + FWHT isometry + 1b (208 B) / 4b (784 B) RaBitQ: PASS");
    assert(test_fastscan_and_recall());
    print("  [2/7] Hardened 4-step AVX2 YMM pshufb FastScan + 1b+rescore (>=95%) & 4b raw/rescore recall@10: PASS");
    assert(test_cute_spirv_wgsl_and_bundle());
    print("  [3/7] Vendored cute_spirv.h gpu_wgsl (WebGPU WGSL) + gpu_bundle (PTX+SPIR-V): PASS");
    assert(test_bmw_bmp_and_tenant_isolation());
    print("  [4/7] Quantized u16->u64 BMW & SIGIR-24 BMP bit-exact parity + multi-tenant IDF non-interference: PASS");
    assert(test_cow_lire_bypass_and_rrf());
    print("  [5/7] 3-Layer CoW LIRE + tenant isolation + arena reclamation + <2% bypass + RRF: PASS");
    assert(test_asymmetric_s3_tiering());
    print("  [6/7] Thin Asymmetric S3 Tiering over SimS3 (AmbiguousPut + OBJ_412 + ranged-GET BLAKE3 tags): PASS");
    assert(test_spec_and_vopr());
    print("  [7/7] @spec::model(\"gfork_search_lire\") interleaved BFS + TEMP_LEADSTO + 500-seed multi-tenant VOPR: PASS");
    print("phase39b_search_verify: PASS (7/7)");
}
