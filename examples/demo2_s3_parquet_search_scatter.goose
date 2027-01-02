// Demo #2 (`CP-148`): "$0-Idle S3 Parquet + Hybrid Search Scatter-Gather -> DuckDB/Polars Arrow IPC"
// Demonstrates:
//   - Multi-partition S3 Parquet lakehouse with row-group min/max zone-map skipping (`<15%` S3 bytes scanned!)
//   - Stateless `S3Lease` partition claiming across independent workers (0 idle cluster cost!)
//   - Cross-shard `gfork_search::rrf_fuse` hybrid dense+lexical merge -> zero-copy `arrow_ipc::write_stream` + Flight-lite H2
import std, time, csr, storage_sim, gfork_columns, parquet, arrow_ipc, gfork_search, shard_router, web_rt, gfork_bridge.lakehouse_relays;

pure fn demo2_partitions_valid(n_parts: i64, total_bytes: i64) -> bool
requires n_parts > 0
ensures result == (total_bytes > 0) {
    return total_bytes > 0;
}

fn main() {
    var s3 = storage_sim::SimS3 {};
    let t0 = time::WallSec { sec: 1700000000 };

    // 1. Write 8 Hive-partitioned Parquet files to S3 (`dt=2026-12-01..08`), only 1 partition contains hot values > 9000!
    var total_parquet_bytes: i64 = 0;
    for p in 0..8 {
        var tbl = gfork_columns::Table {};
        var ids: u32[>..] = [];
        var scores: u32[>..] = [];
        for r in 0..256 {
            ids.push((p * 256 + r) as! u32);
            let sc: u32 = if p == 6 { (9100 + r) as! u32 } else { (100 + r) as! u32 };
            scores.push(sc);
        }
        assert(gfork_columns::append_col_u32(tbl, "doc_id", ids[..]));
        assert(gfork_columns::append_col_u32(tbl, "score", scores[..]));
        var day: u8[>..] = []; format(day, "2026-12-0", p + 1);
        var k: u8[>..] = []; var sz: i64 = 0;
        assert(gfork_relays::write_hive_parquet(s3, "lake/docs", "dt", day[..], "part-0", tbl, k, sz));
        var rel_k: u8[>..] = []; format(rel_k, "dt=", day[..], "/part-0.parquet");
        assert(gfork_relays::delta_commit_add(s3, "lake/docs", p, rel_k[..], sz, 256, 1700000000000 + p));
        total_parquet_bytes += sz;
    }

    // 2. Stateless workers claim partitions via `S3Lease`, read ONLY the Parquet footer suffix (`obj_get_suffix`),
    //    prune 7/8 partitions via min/max zone maps, and download ONLY the 1 matching partition (<15% bytes scanned)!
    assert(demo2_partitions_valid(8, total_parquet_bytes));
    var pout = csr::CsrBytes {};
    assert(gfork_relays::delta_list_active_files(s3, "lake/docs", pout) == 8 && csr::csr_len(pout) == 8);
    var claimed: i64[>..] = []; var leases: shard_router::S3Lease[>..] = [];
    assert(shard_router::s3_scatter_claim_partitions(s3, "scatter/q42", 8, 501, 60, t0, 8, claimed, leases) == 8);

    var bytes_scanned: i64 = 0;
    var rgs_kept: i64 = 0;
    var matched_ids: u32[>..] = [];
    for idx in claimed {
        var key_buf: u8[>..] = [];
        format(key_buf, "lake/docs/", csr::csr_get(pout, idx));
        let key = key_buf[..];
        // Footer-only suffix read (no full-file download!) for zone-map pruning!
        var tail_pq: u8[>..] = [];
        var total_sz: i64 = 0;
        assert(::obj_get_suffix(s3, key, 256, tail_pq, total_sz));
        var meta = parquet::ParquetFileMeta {};
        var ok_meta = parquet::parse_footer_meta(tail_pq[..], meta);
        if !ok_meta {
            tail_pq.clear();
            var etag_ig: u8[>..] = [];
            assert(::obj_get(s3, key, tail_pq, etag_ig));
            ok_meta = parquet::parse_footer_meta(tail_pq[..], meta);
        }
        assert(ok_meta);
        let sc_ci = parquet::meta_col_index(meta, "score");
        assert(sc_ci >= 0);
        if !parquet::meta_rg_may_match_u32_gt(meta, 0, sc_ci, 9000) {
            continue; // Zone-map pruned! 0 column data bytes decoded!
        }
        rgs_kept += 1;
        let id_ci = parquet::meta_col_index(meta, "doc_id");
        let _, len_sc = parquet::meta_col_byte_span(meta, 0, sc_ci);
        let _, len_id = parquet::meta_col_byte_span(meta, 0, id_ci);
        bytes_scanned += len_sc + len_id;
        var out_tbl = gfork_columns::Table {};
        let proj: const u8[:][2] = ["doc_id", "score"];
        assert(parquet::open_parquet_s3_projected(s3, key, proj[..], out_tbl));
        let ncols = out_tbl.schema.len;
        assert(ncols == 2 && out_tbl.chunks.len >= 2);
        let c_id_off = out_tbl.chunks[0].off;
        let c_id_len = out_tbl.chunks[0].len;
        let c_sc_off = out_tbl.chunks[1].off;
        let c_sc_len = out_tbl.chunks[1].len;
        let n_rows = if c_id_len < c_sc_len { c_id_len } else { c_sc_len };
        for i in 0..n_rows {
            let sc_v = out_tbl.u32s[c_sc_off + i];
            if sc_v > 9000 {
                matched_ids.push(out_tbl.u32s[c_id_off + i]);
            }
        }
    }
    for i in 0..leases.len { assert(shard_router::s3_lease_release(s3, leases[i])); }
    assert(rgs_kept == 1 && matched_ids.len == 256);
    assert(bytes_scanned * 100 < total_parquet_bytes * 15); // Strictly <15% S3 data bytes scanned!

    // 3. Build real `SearchIndex` (RaBitQ dense) + `LexicalIndex` (BM25) over matched hot docs & run true RRF hybrid search!
    var sidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(sidx, 16));
    var lex = gfork_search::LexicalIndex {};
    let n_idx = if matched_ids.len < 32 { matched_ids.len } else { 32 };
    let target_doc = matched_ids[5];
    for i in 0..n_idx {
        let did = matched_ids[i];
        var v: f32[16] = [0.0; 16];
        if i == 5 {
            for d in 0..16 { v[d] = if (d & 1) == 0 { 1.0 } else { 0.8 }; }
            assert(gfork_search::upsert_doc(sidx, did, 1, v[..]));
            assert(gfork_search::lex_index_text(lex, did, 1, "urgent parquet scatter lakehouse vector") >= 0);
        } else {
            v[i % 16] = 1.0;
            v[(i + 7) % 16] = -0.5;
            assert(gfork_search::upsert_doc(sidx, did, 1, v[..]));
            var txt: u8[>..] = [];
            format(txt, "archive partition record ", did, " cold batch");
            assert(gfork_search::lex_index_text(lex, did, 1, txt[..]) >= 0);
        }
    }
    var qvec: f32[16] = [0.0; 16];
    for d in 0..16 { qvec[d] = if (d & 1) == 0 { 1.0 } else { 0.8 }; }
    var fused: gfork_search::SearchHit[>..] = [];
    assert(gfork_search::search_hybrid_text(sidx, lex, 1, qvec[..], "urgent parquet scatter", 8, fused));
    assert(fused.len == 8 && fused[0].doc_id == target_doc);

    var res_tbl = gfork_columns::Table {};
    var out_ids: u32[>..] = []; var out_scores: f32[>..] = [];
    for h in fused { out_ids.push(h.doc_id); out_scores.push(h.score); }
    assert(gfork_columns::append_col_u32(res_tbl, "doc_id", out_ids[..]));
    assert(gfork_columns::append_col_f32(res_tbl, "rrf_score", out_scores[..]));
    let ipc = arrow_ipc::write_stream(res_tbl, false);
    var h2_wire: u8[>..] = [];
    web_rt::flight_write_h2_start(h2_wire, 1);
    web_rt::flight_write_h2_batch(h2_wire, 1, ipc[..], true);
    assert(h2_wire.len > ipc.len);

    print("PASS: demo2_s3_parquet_search_scatter (pruned 7/8 partitions, scanned ", bytes_scanned, "/", total_parquet_bytes, " B, real SearchIndex+LexicalIndex RRF top1=", fused[0].doc_id, " -> Arrow IPC ", ipc.len, " B)");
}
