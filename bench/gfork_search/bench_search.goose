// Phase 53C Anti-Bench-Tricking `GforkSearch` Benchmark (`bench/gfork_search/bench_search.goose`):
//   1. Non-constant DRAM-resident 50,016-vector AVX2 YMM FastScan at D=1536 (`208 B/vec`, PRNG-filled)
//   2. Warm Dense IVF+RaBitQ1+Rescore Top-10 Query Latency + Exact L2 Ground-Truth `recall@10 >= 0.95` Gate
//   3. Quantized `u16` BMW & BMP Lexical Top-10 vs Vendored SQLite FTS5 Head-to-Head Rival
import std, os, sim, math, spec, gfork_search, sqlite;

fn gen_unit(s: sim::Sim&, dim: i64, center: const f32[:], noise: f32, out: f32[:]) {
    var nsq: f64 = 0.0;
    for i in 0..dim {
        let r = ((sim::next_range(s, 0, 2001) - 1000) as f32) / 1000.0;
        let v = center[i] + noise * r;
        out[i] = v;
        nsq += (v as f64) * v;
    }
    let inv = (1.0 / sqrt(nsq + 1e-12)) as f32;
    for i in 0..dim { out[i] = out[i] * inv; }
}

pure fn l2_sq_f32(a: const f32[:], b: const f32[:]) -> f32 {
    var acc: f32 = 0.0;
    for i in 0..a.len {
        let d = a[i] - b[i];
        acc += d * d;
    }
    return acc;
}

fn main() {
    var n_dense: i64 = 4096;
    let av = args();
    if av.len >= 2 {
        let v, ok = parse_int(av[1]);
        if ok && v >= 256 { n_dense = v; }
    }
    var prng = sim::Sim {};
    sim::init_seed(prng, 39299, 20000000);

    // 1. Non-constant DRAM-resident AVX2 YMM FastScan at D = 1536 (`1,563` blocks = `50,016` vecs > 10 MiB!)
    let dim: i64 = 1536;
    let cbytes = dim / 8; // 192 B
    let n_blks: i64 = 1563; // 50,016 vectors (~9.6 MiB packed + 800 KiB meta -> exceeds L2!)
    let blk_bytes = cbytes * 32; // 6,144 B
    var packed: u8[>..] = [];
    packed.resize(n_blks * blk_bytes, 0);
    var st_rng: u64 = 0xD1B54A32D192ED03;
    for i in 0..packed.len {
        st_rng ^= st_rng >> 12;
        st_rng ^= st_rng << 25;
        st_rng ^= st_rng >> 27;
        packed[i] = ((st_rng * 0x2545F4914F6CDD1D) >> 56) as! u8;
    }
    var metas: gfork_search::RaBitQ1Meta[>..] = [];
    metas.resize(n_blks * 32, gfork_search::RaBitQ1Meta { f_add: 1.0, f_rescale: 0.05, pop_cnt: 768, doc_id: 1 });
    for i in 0..metas.len { metas[i].doc_id = (i + 1) as! u32; metas[i].pop_cnt = (700 + (i & 127)) as! u16; }
    var q_rot: f32[1536] = [0.0; 1536];
    for i in 0..dim { q_rot[i] = (sim::next_range(prng, 0, 2001) - 1000) / 1000.0; }
    var fq = gfork_search::FastScanQuery {};
    gfork_search::prepare_fastscan_query(q_rot[..], fq);
    var dists: f32[32] = [0.0; 32];

    let iters: i64 = 12;
    var sink: f64 = 0.0;
    let t0 = clock_ns();
    for _ in 0..iters {
        for bi in 0..n_blks {
            gfork_search::fastscan32_1bit_l2(fq, packed[bi * blk_bytes..(bi + 1) * blk_bytes],
                                             metas[bi * 32..(bi + 1) * 32], 32, dists[..]);
            sink += dists[0];
        }
    }
    let dt_fs_ns = clock_ns() - t0;
    let total_vecs = iters * n_blks * 32;
    let ns_per_vec = (dt_fs_ns as f64) / total_vecs;
    let gbps = ((total_vecs * cbytes) as f64) / dt_fs_ns;
    print("GforkSearch [FastScan1b DRAM 50k Non-Const D=1536]: ", total_vecs, " vecs in ",
          (dt_fs_ns as f64) / 1e6, " ms -> ", ns_per_vec, " ns/vec (", gbps, " GB/s, sink=", sink, ")");

    // 2. Warm Dense IVF+RaBitQ1+Rescore Top-10 Query Latency + Exact Brute-Force L2 `recall@10` Gate!
    let n_c: i64 = 16;
    var cents: f32[>..] = [];
    cents.resize(n_c * dim, 0.0);
    let zero1536: f32[1536] = [0.0; 1536];
    for c in 0..n_c { gen_unit(prng, dim, zero1536[..], 1.0, cents[c * dim..(c + 1) * dim]); }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, cents[..], 0x39B99, 256, 1024));
    var corpus: f32[>..] = [];
    corpus.resize(n_dense * dim, 0.0);
    for d in 0..n_dense {
        let c = d % n_c;
        gen_unit(prng, dim, cents[c * dim..(c + 1) * dim], 0.35, corpus[d * dim..(d + 1) * dim]);
        assert(gfork_search::upsert_doc(idx, d as! u32, 1, corpus[d * dim..(d + 1) * dim]));
    }
    for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }
    var masks: gfork_search::MorselMask[>..] = [];
    let ea: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, ea[..], false, masks);

    let nq: i64 = 32;
    var queries: f32[>..] = [];
    queries.resize(nq * dim, 0.0);
    for qi in 0..nq {
        let c = qi % n_c;
        gen_unit(prng, dim, cents[c * dim..(c + 1) * dim], 0.25, queries[qi * dim..(qi + 1) * dim]);
    }
    var hits: gfork_search::SearchHit[>..] = [];
    var recall_hits: i64 = 0;
    let t1 = clock_ns();
    for qi in 0..nq {
        let _ = gfork_search::search_dense(idx, 1, queries[qi * dim..(qi + 1) * dim], masks[..], mcnt, 10, 8, 128, hits);
    }
    let dt_q_ns = clock_ns() - t1;
    // Measure exact ground-truth `recall@10` outside timed loop!
    var gt_ids: u32[10] = [0; 10];
    var gt_d: f32[10] = [1e30; 10];
    for qi in 0..nq {
        let qv = queries[qi * dim..(qi + 1) * dim];
        for k in 0..10 { gt_ids[k] = 0; gt_d[k] = 1e30; }
        for d in 0..n_dense {
            let dd = l2_sq_f32(qv, corpus[d * dim..(d + 1) * dim]);
            if dd < gt_d[9] {
                var pos: i64 = 9;
                while pos > 0 && dd < gt_d[pos - 1] {
                    gt_d[pos] = gt_d[pos - 1];
                    gt_ids[pos] = gt_ids[pos - 1];
                    pos -= 1;
                }
                gt_d[pos] = dd;
                gt_ids[pos] = d as! u32;
            }
        }
        let _ = gfork_search::search_dense(idx, 1, qv, masks[..], mcnt, 10, 8, 128, hits);
        for h in hits {
            for k in 0..10 {
                if h.doc_id == gt_ids[k] { recall_hits += 1; break; }
            }
        }
    }
    let recall10 = (recall_hits as f64) / (nq * 10);
    print("GforkSearch [Warm Dense D=1536 Top-10, N=", n_dense, " vecs, nprobe=8, rescore=128]: ",
          ((dt_q_ns as f64) / nq) / 1e6, " ms/query | recall@10=", recall10);
    assert(recall10 >= 0.95);

    // 3. Quantized `u16` BMW & BMP Lexical Top-10 vs Vendored SQLite FTS5 Rival (16,384 docs)
    var lex = gfork_search::LexicalIndex {};
    let n_lex: i64 = 16384;
    var lmasks: gfork_search::MorselMask[>..] = [];
    for _ in 0..8 { lmasks.push(gfork_search::morsel_all(2048)); }
    let fts_db = sqlite::open(":memory:");
    assert(fts_db != 0);
    let _ = sqlite::exec(fts_db, "CREATE VIRTUAL TABLE docs USING fts5(body); BEGIN;");
    let st_ins = sqlite::prepare(fts_db, "INSERT INTO docs(rowid, body) VALUES(?, ?);");
    var doc_txt: u8[>..] = [];
    for d in 0..n_lex {
        doc_txt.clear();
        for ti in 0..4 {
            let term = sim::next_range(prng, 1, 257) as! u32;
            let boost: f32 = if (d % 512) == 0 { 8.0 } else { 1.0 };
            let imp = gfork_search::quantize_impact_u16(((sim::next_range(prng, 1, 50) * 0.1) as f32) * boost, 100.0);
            gfork_search::lex_add_posting(lex, 1, d as! u32, term, imp);
            if ti > 0 { doc_txt.push(' '); }
            format(doc_txt, "t", term);
        }
        sqlite::stmt_reset(st_ins);
        let _ = sqlite::bind_i64(st_ins, 1, d + 1);
        let _ = sqlite::bind_text(st_ins, 2, doc_txt[..]);
        let _ = sqlite::step(st_ins);
    }
    let _ = sqlite::exec(fts_db, "COMMIT;");
    let st_q = sqlite::prepare(fts_db, "SELECT rowid FROM docs WHERE docs MATCH 't7 OR t42 OR t119' ORDER BY bm25(docs) LIMIT 10;");

    var bhits: gfork_search::LexHit[>..] = [];
    var phits: gfork_search::LexHit[>..] = [];
    let lq_t: u32[3] = [7, 42, 119];
    let lq_w: u16[3] = [3, 2, 1];
    let l_iters: i64 = 200;
    var b_eval: i64 = 0; var b_skip: i64 = 0;
    let t2 = clock_ns();
    for _ in 0..l_iters {
        let ev, sk = gfork_search::search_bmw_u16(lex, 1, lq_t[..], lq_w[..], lmasks[..], 10, bhits);
        b_eval += ev; b_skip += sk;
    }
    let dt_bmw_ns = clock_ns() - t2;

    var p_eval: i64 = 0; var p_skip: i64 = 0;
    let t3 = clock_ns();
    for _ in 0..l_iters {
        let ev, sk = gfork_search::search_bmp_u16(lex, 1, lq_t[..], lq_w[..], lmasks[..], 10, phits);
        p_eval += ev; p_skip += sk;
    }
    let dt_bmp_ns = clock_ns() - t3;

    var fts_cnt: i64 = 0;
    let t4 = clock_ns();
    for _ in 0..l_iters {
        sqlite::stmt_reset(st_q);
        while sqlite::step(st_q) == 1 { fts_cnt += 1; }
    }
    let dt_fts_ns = clock_ns() - t4;
    sqlite::close(fts_db);

    assert(bhits.len == phits.len && bhits.len > 0 && bhits[0].doc_id == phits[0].doc_id);
    let bmw_us = ((dt_bmw_ns as f64) / l_iters) / 1e3;
    let bmp_us = ((dt_bmp_ns as f64) / l_iters) / 1e3;
    let fts_us = ((dt_fts_ns as f64) / l_iters) / 1e3;
    print("GforkSearch [BMW u16 16,384 docs Top-10]: ", bmw_us, " us/query (vs SQLite FTS5: ", fts_us / max(bmw_us, 0.01), "x)");
    print("GforkSearch [BMP u16 16,384 docs Top-10]: ", bmp_us, " us/query (vs SQLite FTS5: ", fts_us / max(bmp_us, 0.01), "x)");
    print("SQLite FTS5 [bm25 16,384 docs Top-10]:    ", fts_us, " us/query (hits=", fts_cnt / l_iters, ")");
}
