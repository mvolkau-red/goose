// Phase 39 Stage 39B Benchmark (`bench/gfork_search/bench_search.goose`):
// Measures:
//   1. Hardened 4-step `vpaddb` + AVX2 YMM even/odd `i16x16` `pshufb` FastScan throughput at D=1536 (`208 B/vec`)
//   2. Warm Dense IVF+RaBitQ1+Rescore Top-10 Query Latency (2,048 x D=1536 vectors, pre-generated queries)
//   3. Quantized `u16`->`u64` BMW & SIGIR-24 BMP Lexical Top-10 Query Latency & Block Skip Rate (16,384 docs)
import std, sim, math, spec, gfork_search;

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

fn main() {
    var prng = sim::Sim {};
    sim::init_seed(prng, 39299, 5000000);

    // 1. Raw Hardened AVX2 YMM FastScan microbenchmark at D = 1536 (`208 B/vec`, 32,768 vectors = 1,024 blocks)
    let dim: i64 = 1536;
    let cbytes = dim / 8; // 192 B
    let n_blks: i64 = 1024; // 32,768 vectors
    let blk_bytes = cbytes * 32; // 6,144 B
    var packed: u8[>..] = [];
    packed.resize(n_blks * blk_bytes, 0x5A);
    var metas: gfork_search::RaBitQ1Meta[>..] = [];
    metas.resize(n_blks * 32, gfork_search::RaBitQ1Meta { f_add: 1.0, f_rescale: 0.05, pop_cnt: 768, doc_id: 1 });
    var q_rot: f32[1536] = [0.0; 1536];
    for i in 0..dim { q_rot[i] = (sim::next_range(prng, 0, 2001) - 1000) / 1000.0; }
    var fq = gfork_search::FastScanQuery {};
    gfork_search::prepare_fastscan_query(q_rot[..], fq);
    var dists: f32[32] = [0.0; 32];

    let iters: i64 = 16;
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
    print("GforkSearch [FastScan1b D=1536 208B/vec]: ", total_vecs, " vecs in ",
          (dt_fs_ns as f64) / 1e6, " ms -> ", ns_per_vec, " ns/vec (", gbps, " GB/s, sink=", sink, ")");

    // 2. End-to-End Warm Dense IVF+RaBitQ1+Rescore Top-10 Query Latency (2,048 x D=1536, 16 clusters)
    let n_c: i64 = 16;
    let n_v: i64 = 2048;
    var cents: f32[>..] = [];
    cents.resize(n_c * dim, 0.0);
    var zero1536: f32[1536] = [0.0; 1536];
    for c in 0..n_c { gen_unit(prng, dim, zero1536[..], 1.0, cents[c * dim..(c + 1) * dim]); }
    var idx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(idx, dim, cents[..], 0x39B99, 256, 1024));
    var vbuf: f32[1536] = [0.0; 1536];
    for d in 0..n_v {
        let c = d % n_c;
        gen_unit(prng, dim, cents[c * dim..(c + 1) * dim], 0.35, vbuf[..]);
        assert(gfork_search::upsert_doc(idx, d as! u32, 1, vbuf[..]));
    }
    for c in 0..idx.num_clusters { assert(gfork_search::compact_cluster_cow(idx, c)); }
    var masks: gfork_search::MorselMask[>..] = [];
    let ea: gfork_search::MorselMask[0] = [];
    let mcnt = gfork_search::build_tenant_morsel_masks(idx, 1, ea[..], false, masks);

    // Pre-generate all query vectors BEFORE starting timer (0 PRNG noise inside timed loop!)
    let nq: i64 = 50;
    var queries: f32[>..] = [];
    queries.resize(nq * dim, 0.0);
    for qi in 0..nq {
        let c = qi % n_c;
        gen_unit(prng, dim, cents[c * dim..(c + 1) * dim], 0.30, queries[qi * dim..(qi + 1) * dim]);
    }
    var hits: gfork_search::SearchHit[>..] = [];
    let t1 = clock_ns();
    for qi in 0..nq {
        let _ = gfork_search::search_dense(idx, 1, queries[qi * dim..(qi + 1) * dim], masks[..], mcnt, 10, 4, 64, hits);
    }
    let dt_q_ns = clock_ns() - t1;
    print("GforkSearch [Warm Dense D=1536 Top-10, 2048 vecs, nprobe=4, rescore=64]: ",
          ((dt_q_ns as f64) / nq) / 1e6, " ms/query (last_hits=", hits.len, ")");

    // 3. Quantized `u16`->`u64` BMW & SIGIR-24 BMP Lexical Top-10 Benchmark (16,384 docs, 128 blocks)
    var lex = gfork_search::LexicalIndex {};
    let n_lex: i64 = 16384;
    var lmasks: gfork_search::MorselMask[>..] = [];
    for _ in 0..8 { lmasks.push(gfork_search::morsel_all(2048)); }
    for d in 0..n_lex {
        for _ in 0..4 {
            let term = sim::next_range(prng, 1, 257) as! u32;
            let boost: f32 = if (d % 512) == 0 { 8.0 } else { 1.0 };
            let imp = gfork_search::quantize_impact_u16(((sim::next_range(prng, 1, 50) * 0.1) as f32) * boost, 100.0);
            gfork_search::lex_add_posting(lex, 1, d as! u32, term, imp);
        }
    }
    var bhits: gfork_search::LexHit[>..] = [];
    var phits: gfork_search::LexHit[>..] = [];
    let lq_t: u32[3] = [7, 42, 119];
    let lq_w: u16[3] = [3, 2, 1];
    let l_iters: i64 = 200;
    var b_eval: i64 = 0;
    var b_skip: i64 = 0;
    let t2 = clock_ns();
    for _ in 0..l_iters {
        let ev, sk = gfork_search::search_bmw_u16(lex, 1, lq_t[..], lq_w[..], lmasks[..], 10, bhits);
        b_eval += ev;
        b_skip += sk;
    }
    let dt_bmw_ns = clock_ns() - t2;

    var p_eval: i64 = 0;
    var p_skip: i64 = 0;
    let t3 = clock_ns();
    for _ in 0..l_iters {
        let ev, sk = gfork_search::search_bmp_u16(lex, 1, lq_t[..], lq_w[..], lmasks[..], 10, phits);
        p_eval += ev;
        p_skip += sk;
    }
    let dt_bmp_ns = clock_ns() - t3;
    assert(bhits.len == phits.len && bhits.len > 0 && bhits[0].doc_id == phits[0].doc_id);
    print("GforkSearch [BMW u16 16,384 docs Top-10]: ", ((dt_bmw_ns as f64) / l_iters) / 1e3,
          " us/query (eval=", b_eval / l_iters, ", skipped=", b_skip / l_iters, ")");
    print("GforkSearch [BMP u16 16,384 docs Top-10]: ", ((dt_bmp_ns as f64) / l_iters) / 1e3,
          " us/query (eval=", p_eval / l_iters, ", skipped=", p_skip / l_iters, ")");
}
