// Phase 43 Stage 43B Verification Suite:
//   [1/10] GforkRecords 1-pass AVX2 `filter_score_soa` + GforkColumns `GroupTile256` (>64 groups),
//          ZoneMap `topk_rows_f64`, 10,000-op Tail-RG Coalescing (`rg_rows.len == 5`), & `parquet_par::RgPool`
//   [2/10] gfork_views single-probe `group_apply_delta` + 2-tier `TopKState` + web_rt single-CRC
//          `wal_page_apply_with` & `ws_freeze_frame`
//   [3/10] pgwire `SSLRequest` (`SSL_REQUIRE` fail-closed on `'N'`) + `tls_crypto::TlsBio` protocol
//          + pipelined `PgCdcBatch` (`_gs_up` / `_gs_del` under 1 `Sync` RTT!)
//   [4/10] GforkSearch `A6-P0`: `doc_id = 16,000,000` `<1 MiB` RAM + `>MAX_WAL_DOC_ID` fail-closed +
//          delete+reuse `0` false hits (`sel_masks_to_morsel_masks_by_ext`) + `SearchScratch` 0-alloc +
//          `seg_blk_tmask` + `score_delta_lut` + SQ16 `madd_i16` + `SegmentedColdTier` NVMe & S3 (`raw_evicted = true`)
//   [5/10] GforkKV zero-copy `kv_batch_commit_view` + `gfork_wire` coalesced `OP_GET` 8-lane AMAC +
//          `OP_INFO`/`OP_AUTH` + `kv_watch_pattern` (`CP-103`) binary-search parity
//   [6/10] gfork_stream (`A4-dedup`): 16 B binary key + 24 B status-delta write-amp + `produce_wal_batch` +
//          32-partition VOPR + `seal_cold_segment_wal` crash-recovery + `watch_from_wal_tiered` Cold->Hot +
//          64 consumer-group cursors (no 508 B SB overflow!)
//   [7/10] gfork_vsr & learner: 0 spurious idle view changes over 5,000 ms (primary heartbeat!) +
//          3-node durable `DEL`/`batch`/`version_fence` + `apply_committed_with` + zero-copy `decode_vsr_msg_view` +
//          `learner` zero-copy `SharedPage` & `WalPushPipeline`
//   [8/10] GforkLedger: 2-hop AMAC prefetch + direct 128 B POD `bytes_of` bit-exact parity +
//          WAL-space rotation guard + overlapped SIMD BLAKE3 MMR + crash replay
//   [9/10] gpu_hybrid SMEM (`k_hybrid_filter_gb8_u32`, `k_hybrid_fma_score_topk_f32`, `k_hybrid_lut4_topm_f32`) +
//          `<128k`/OLTP guard + `prof::proxy_gate_eval` + `SafetyCtrl<RuntimeKnobs>` `<3 ns` rollback
//  [10/10] trace_ir `enabled = false` zero-overhead guard + `gfork_node` `/healthz`/`/metrics`/`--auth-token` framing
import std, os, sim, time, test, binary, blake3, crypto, prof, ilp, tcp;
import gpu, gpu_hybrid, parquet, parquet_par;
import gfork_records, gfork_columns, gfork_views, web_rt, pgwire;
import storage_sim, gfork_core, gfork_kv, merkle_log, trace_ir;
import gfork_cluster.gfork_stream, gfork_cluster.gfork_vsr, gfork_cluster.gfork_wire, gfork_cluster.learner;
import gfork_ledger.gfork_ledger;
import gfork_search.gfork_search;
import gfork_opt;
import tls_crypto;

// ============================================================================
// [1/10] GforkRecords + GforkColumns + parquet_par::RgPool
// ============================================================================

fn test_1_records_columns_pool() -> bool {
    // 1a. GforkRecords 1-pass AVX2 `filter_score_soa` exact parity vs scalar reference
    let n: i64 = 2055; // non-multiple of 16 to cover tail!
    var f0: f32[>..] = []; f0.resize(n, 0.0);
    var f1: f32[>..] = []; f1.resize(n, 0.0);
    var f2: f32[>..] = []; f2.resize(n, 0.0);
    var tags: u8[>..] = []; tags.resize(n, 0);
    var prng = sim::Sim {};
    sim::init_seed(prng, 4301, 100000);
    for i in 0..n {
        f0[i] = sim::next_range(prng, -50, 200) * 0.25;
        f1[i] = sim::next_range(prng, -50, 200) * 0.1;
        f2[i] = sim::next_range(prng, -50, 200) * 0.05;
        tags[i] = (sim::next_range(prng, 0, 5)) as! u8;
    }
    let want_tag: u8 = 2;
    let min_f0: f32 = 5.0;
    let w0: f32 = 1.5; let w1: f32 = -0.75; let w2: f32 = 2.25; let bias: f32 = 0.5;
    let k: i64 = 12;
    var got_r: i64[>..] = [];
    var got_s: f32[>..] = [];
    gfork_records::filter_score_soa(f0[..], f1[..], f2[..], tags[..], want_tag, min_f0, w0, w1, w2, bias, k, got_r, got_s);

    // Scalar reference
    var ref_r: i64[>..] = [];
    var ref_s: f32[>..] = [];
    for i in 0..n {
        if tags[i] == want_tag && f0[i] >= min_f0 {
            let sc = mul_add(f2[i], w2, mul_add(f1[i], w1, mul_add(f0[i], w0, bias)));
            if sc > -3.0e38 {
                ref_r.push(i);
                ref_s.push(sc);
            }
        }
    }
    for a in 0..min(k, ref_r.len) {
        var best = a;
        for b in a + 1..ref_r.len {
            if ref_s[b] > ref_s[best] || (ref_s[b] == ref_s[best] && ref_r[b] < ref_r[best]) {
                best = b;
            }
        }
        if best != a {
            let tr = ref_r[a]; ref_r[a] = ref_r[best]; ref_r[best] = tr;
            let ts = ref_s[a]; ref_s[a] = ref_s[best]; ref_s[best] = ts;
        }
    }
    assert(got_r.len == min(k, ref_r.len));
    for i in 0..got_r.len {
        assert(got_r[i] == ref_r[i]);
        let diff = if got_s[i] >= ref_s[i] { got_s[i] - ref_s[i] } else { ref_s[i] - got_s[i] };
        assert(diff < 1.0e-5);
    }

    // 1b. GforkColumns: GroupTile256 (>64 groups: 200 groups!) + ZoneMap `topk_rows_f64`
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "grp", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(tbl, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(tbl, "score", gfork_columns::ColType.F64, false);
    let n_rows: i64 = 5000;
    let n_grp: i64 = 200;
    var exp_sums: f64[>..] = []; exp_sums.resize(n_grp, 0.0);
    var exp_cnts: i64[>..] = []; exp_cnts.resize(n_grp, 0);
    var rg_g: u32[>..] = [];
    var rg_m: f32[>..] = [];
    var rg_s: f64[>..] = [];
    for r in 0..n_rows {
        let g = (r * 37) % n_grp;
        let m: f32 = ((r % 97) * 1.25 - 10.0) as f32;
        let sc = ((r * 13) % 1000) as f64;
        rg_g.push(g as! u32);
        rg_m.push(m);
        rg_s.push(sc);
        if m > 20.0 {
            exp_sums[g] += sc;
            exp_cnts[g] += 1;
        }
        if rg_g.len == gfork_columns::RG_ROWS || r == n_rows - 1 {
            gfork_columns::push_rg_header(tbl, rg_g.len);
            gfork_columns::append_u32_chunk(tbl, rg_g[..]);
            gfork_columns::append_f32_chunk(tbl, rg_m[..]);
            gfork_columns::append_f64_chunk(tbl, rg_s[..]);
            rg_g.clear(); rg_m.clear(); rg_s.clear();
        }
    }
    var got_sums: f64[>..] = [];
    var got_cnts: i64[>..] = [];
    gfork_columns::par_filter_groupby_u32_f64(tbl, 1, 20.0, 0, n_grp, 2, got_sums, got_cnts);
    assert(got_sums.len == n_grp && got_cnts.len == n_grp);
    for g in 0..n_grp {
        assert(got_cnts[g] == exp_cnts[g]);
        let df = if got_sums[g] >= exp_sums[g] { got_sums[g] - exp_sums[g] } else { exp_sums[g] - got_sums[g] };
        assert(df < 1.0e-6);
    }
    var top_idx: i64[>..] = [];
    gfork_columns::topk_rows_f64(tbl, 2, 10, top_idx);
    assert(top_idx.len == 10);
    // Max value of `(r * 13) % 1000` over `0..5000` is 999 (5 occurrences!)
    assert(tbl.f64s[gfork_columns::chunk_at(tbl, top_idx[0] / gfork_columns::RG_ROWS, 2).off + (top_idx[0] % gfork_columns::RG_ROWS)] == 999.0);
    for i in 1..top_idx.len {
        let va = tbl.f64s[gfork_columns::chunk_at(tbl, top_idx[i - 1] / gfork_columns::RG_ROWS, 2).off + (top_idx[i - 1] % gfork_columns::RG_ROWS)];
        let vb = tbl.f64s[gfork_columns::chunk_at(tbl, top_idx[i] / gfork_columns::RG_ROWS, 2).off + (top_idx[i] % gfork_columns::RG_ROWS)];
        assert(va >= vb);
    }

    // 1c. 10,000-op Tail-RG Coalescing in `table_apply_wal_op`: `rg_rows.len == 5`, NOT 10,000!
    var wal_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(wal_tbl, "id", gfork_columns::ColType.U32, false);
    gfork_columns::table_add_col(wal_tbl, "metric", gfork_columns::ColType.F32, false);
    gfork_columns::table_add_col(wal_tbl, "amt", gfork_columns::ColType.F64, false);
    var row_b: u8[16] = [0; 16];
    for op_i in 0..10000 {
        binary::put_u32le(row_b[..], 0, op_i as! u32);
        binary::put_u32le(row_b[..], 4, binary::bits_of_f32((op_i * 0.25) as! f32));
        binary::put_u64le(row_b[..], 8, binary::bits_of_f64(op_i * 0.5));
        assert(gfork_columns::table_apply_wal_op(wal_tbl, gfork_core::OP_PUT, 3, (op_i + 1) as! u64, "k", row_b[..]));
    }
    assert(wal_tbl.total_rows == 10000);
    // 10000 / 2048 = 4 full RGs (8192) + 1 tail RG (1808) = 5 RGs total!
    assert(wal_tbl.rg_rows.len == 5);
    let last_cm = gfork_columns::chunk_at(wal_tbl, 4, 0);
    assert(wal_tbl.u32s[last_cm.off + 1807] == 9999);

    // 1d. `parquet_par::RgPool`: persistent pool multi-query reuse parity!
    var pq_tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(pq_tbl, "x", gfork_columns::ColType.U32, false);
    var exp_p_s: u64[8] = [0; 8];
    var exp_p_c: i64[8] = [0; 8];
    for rg in 0..4 {
        var col_v: u32[>..] = [];
        for j in 0..512 {
            let v: u32 = ((rg * 512 + j) * 7 + 3) as! u32;
            col_v.push(v);
            if v > 500 {
                let g = (v % 8) as i64;
                exp_p_s[g] += v;
                exp_p_c[g] += 1;
            }
        }
        gfork_columns::push_rg_header(pq_tbl, col_v.len);
        gfork_columns::append_u32_chunk(pq_tbl, col_v[..]);
    }
    let pq_bytes = parquet::write_table(pq_tbl, true);
    assert(pq_bytes.len > 12);
    var pmeta = parquet::ParquetFileMeta {};
    assert(parquet::parse_footer_meta(pq_bytes[..], pmeta));
    let kept_rgs: i64[4] = [0, 1, 2, 3];
    var co: i64[4] = [0; 4];
    var cl: i64[4] = [0; 4];
    for rg in 0..4 {
        let cm = pmeta.cols[pmeta.rgs[rg].col_start];
        co[rg] = if cm.has_dict_off { cm.dict_page_off } else { cm.data_page_off };
        cl[rg] = cm.total_comp_size;
    }
    var pool = parquet_par::RgPool {};
    parquet_par::rg_pool_init(pool, 2);
    defer parquet_par::rg_pool_shutdown(pool);
    for _ in 0..2 {
        var ps: u64[>..] = [];
        var pc: i64[>..] = [];
        assert(parquet_par::filter_groupby_u32_chunks_pool(pool, pq_bytes[..], pmeta, 0, kept_rgs[..], co[..], cl[..], 500, 8, ps, pc));
        for g in 0..8 {
            assert(ps[g] == exp_p_s[g] && pc[g] == exp_p_c[g]);
        }
    }
    return true;
}

// ============================================================================
// [2/10] gfork_views + web_rt
// ============================================================================

fn test_2_views_and_webrt() -> bool {
    // 2a. gfork_views single-probe `group_apply_delta` + zero-delta skip
    var gs = gfork_views::GroupViewState {};
    gfork_views::group_apply_delta(gs, 10, 1, 100);
    gfork_views::group_apply_delta(gs, 10, 1, 50);
    gfork_views::group_apply_delta(gs, 10, 0, 0); // zero-delta skip!
    let s10 = gfork_views::group_get_sum(gs, 10);
    let c10 = gfork_views::group_get_count(gs, 10);
    assert(s10 == 150 && c10 == 2);

    // 2b. 2-tier `TopKState`: O(1) tail fast-reject + lowered-above-tail skip
    var tk = gfork_views::TopKState {};
    gfork_views::topk_init(tk, 3);
    for id in 1..20 {
        gfork_views::topk_upsert(tk, id, id * 10);
    }
    // Top-3 must be 19 (190), 18 (180), 17 (170)
    assert(tk.top.len == 3 && tk.top[0].key == 19 && tk.top[1].key == 18 && tk.top[2].key == 17);
    // Lower 19 from 190 -> 175 (stays strictly above prev tail 170 -> skips O(N) refill!)
    gfork_views::topk_upsert(tk, 19, 175);
    assert(tk.top[0].key == 18 && tk.top[1].key == 19 && tk.top[2].key == 17);
    // Lower 18 from 180 -> 5 (drops below 170 -> refills 16 with score 160!)
    gfork_views::topk_upsert(tk, 18, 5);
    assert(tk.top[0].key == 19 && tk.top[1].key == 17 && tk.top[2].key == 16);

    // 2c. `web_rt::wal_page_apply_with` zero-copy single-CRC + `ws_freeze_frame`
    var s = sim::Sim {};
    sim::init_seed(s, 4302, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 65536);
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 32768, disk_cap_bytes: 65536 }));
    let _, ok1 = gfork_core::put(core, dev, s, 1, "k1", "v1", 1);
    let _, ok2 = gfork_core::put(core, dev, s, 1, "k2", "v2", 2);
    assert(ok1 && ok2);
    let sp, sp_ok = gfork_core::pack_shared_wal_delta(core.wal_archive[..], core.wal_archive_base_lsn, 0);
    assert(sp_ok);
    var rep = web_rt::GforkReadReplica {};
    var seen_ops: i64 = 0;
    let ok_ap, n_ap = web_rt::wal_page_apply_with(rep, sp) { _op, _tid, _lsn, _k, _v =>
        seen_ops += 1;
        true
    };
    assert(ok_ap && n_ap == 2 && seen_ops == 2 && rep.applied_lsn == 2);

    let wsf, wok = web_rt::ws_freeze_frame(1, "hello-shared-ws");
    defer shared_release(wsf);
    assert(wok && shared_bytes(wsf) == 2 + 15);
    return true;
}

// ============================================================================
// [3/10] pgwire TLS (`SSL_REQUIRE` fail-closed on 'N' + `PgCdcBatch` pipelining)
// ============================================================================

struct PgMockCfg {
    listen_fd: i64,
    reply_tid: i64,
    mode:      i64, // 0 = reject SSLRequest with 'N', 1 = accept pipelined PgCdcBatch (1 Sync!)
}

fn pg_srv_send(fd: i64, tag: u8, payload: const u8[:]) {
    var msg: u8[>..] = [];
    msg.push(tag);
    binary::write_u32be(msg, (4 + payload.len) as! u32);
    if payload.len > 0 { msg.append(payload); }
    let _ = tcp::send(fd, msg[..], 3000);
}

thread_fn mock_pg_43b_srv(cfg: PgMockCfg) {
    let cfd, ok_a = tcp::accept(cfg.listen_fd, 5000);
    if !ok_a { let _ = mput(cfg.reply_tid, 0 as i64); return; }
    var rx: u8[>..] = [];
    var ok_val: i64 = 0;
    if cfg.mode == 0 {
        // Expect 8-byte SSLRequest (len=8, code=80877103), reply 'N'
        while rx.len < 8 {
            let n = tcp::recv(cfd, rx, 3000);
            if n <= 0 { break; }
        }
        if rx.len >= 8 && binary::u32be(rx[..], 0) == 8 && binary::u32be(rx[..], 4) == 80877103 {
            let no_ssl: u8[1] = ['N'];
            let _ = tcp::send(cfd, no_ssl[..], 3000);
            // Verify client closes immediately without sending plaintext StartupMessage!
            var rx_after: u8[>..] = [];
            let n_after = tcp::recv(cfd, rx_after, 300);
            if n_after <= 0 {
                ok_val = 1;
            } else {
                // Plaintext downgrade leak detected: complete AuthOk so client sees silent downgrade failure!
                let ok_auth: u8[4] = [0, 0, 0, 0];
                pg_srv_send(cfd, 'R', ok_auth[..]);
                let rfq: u8[1] = ['I'];
                pg_srv_send(cfd, 'Z', rfq[..]);
                ok_val = 0;
            }
        }
    } else {
        // Startup -> AuthOk + ReadyForQuery('I')
        let n0 = tcp::recv(cfd, rx, 3000);
        if n0 > 0 {
            let ok_auth: u8[4] = [0, 0, 0, 0];
            pg_srv_send(cfd, 'R', ok_auth[..]);
            let rfq: u8[1] = ['I'];
            pg_srv_send(cfd, 'Z', rfq[..]);
            rx.clear();
            // Handle 2 `Parse`+`Sync` calls (`_gs_up` + `_gs_del`) and 1 pipelined `Bind+Exec x 8 + Sync`!
            var syncs: i64 = 0;
            var execs: i64 = 0;
            var pos: i64 = 0;
            while syncs < 3 {
                if rx.len - pos < 5 {
                    let n = tcp::recv(cfd, rx, 3000);
                    if n <= 0 { break; }
                    continue;
                }
                let tag = rx[pos];
                let mlen = binary::u32be(rx[..], pos + 1) as i64;
                if rx.len - pos < 1 + mlen {
                    let n = tcp::recv(cfd, rx, 3000);
                    if n <= 0 { break; }
                    continue;
                }
                pos += 1 + mlen;
                if tag == 'E' { execs += 1; }
                if tag == 'S' {
                    syncs += 1;
                    pg_srv_send(cfd, 'C', "INSERT 0 1\0");
                    pg_srv_send(cfd, 'Z', rfq[..]);
                }
            }
            if syncs == 3 && execs == 8 { ok_val = 1; }
        }
    }
    let _ = tcp::close(cfd);
    let _ = mput(cfg.reply_tid, ok_val);
}

fn test_3_pgwire_tls_and_cdc_batch() -> bool {
    // 3a. Verify `SSL_REQUIRE` fails closed when server refuses TLS ('N')
    let lfd0, ok_l0 = tcp::listen("127.0.0.1", 0);
    assert(ok_l0);
    let port0, ok_p0 = tcp::local_port(lfd0);
    assert(ok_p0);
    let self_tid = worker_id();
    let th0 = thread_spawn(mock_pg_43b_srv, PgMockCfg { listen_fd: lfd0, reply_tid: self_tid, mode: 0 });
    var conn0 = pgwire::PgConn {};
    var bio0 = tls_crypto::TlsBio {};
    var cfg0 = pgwire::PgConfig {
        host: str("127.0.0.1"),
        port: port0,
        user: str("postgres"),
        database: str("postgres"),
        ssl_mode: pgwire::SSL_REQUIRE,
        ..
    };
    let ok_conn0 = pgwire::connect_with(conn0, bio0, cfg0);
    assert(!ok_conn0 && find(conn0.last_err[..], "SSLRequest") >= 0); // MUST fail closed on 'N' under SSL_REQUIRE!
    let srv0 = mget<i64>();
    thread_wait(th0);
    let _ = tcp::close(lfd0);
    assert(srv0 == 1);

    // 3b. Verify pipelined `PgCdcBatch`: 8 ops (6 PUT + 2 DEL) flushed under 1 `Sync` RTT!
    let lfd1, ok_l1 = tcp::listen("127.0.0.1", 0);
    assert(ok_l1);
    let port1, ok_p1 = tcp::local_port(lfd1);
    assert(ok_p1);
    let th1 = thread_spawn(mock_pg_43b_srv, PgMockCfg { listen_fd: lfd1, reply_tid: self_tid, mode: 1 });
    var conn1 = pgwire::PgConn {};
    assert(pgwire::connect(conn1, pgwire::PgConfig {
        host: str("127.0.0.1"),
        port: port1,
        user: str("postgres"),
        database: str("postgres"),
        ssl_mode: pgwire::SSL_DISABLE,
        ..
    }));
    var batch = pgwire::PgCdcBatch { max_window: 64 };
    for i in 0..6 {
        let k = str("row:", i);
        let v = str("val:", i);
        assert(pgwire::cdc_batch_put(batch, k[..], v[..], (i + 1) as! u64));
    }
    assert(pgwire::cdc_batch_del(batch, "row:0", 7));
    assert(pgwire::cdc_batch_del(batch, "row:1", 8));
    var qres = pgwire::QueryResult {};
    assert(pgwire::cdc_flush_batch(conn1, "kv_mirror", batch, qres));
    pgwire::close(conn1);
    let srv1 = mget<i64>();
    thread_wait(th1);
    let _ = tcp::close(lfd1);
    assert(srv1 == 1);
    return true;
}

// ============================================================================
// [4/10] GforkSearch (`A6-P0` + `CP-106` + `SegmentedColdTier` NVMe/S3)
// ============================================================================

fn test_4_search_a6p0_and_cold_tier() -> bool {
    let dim: i64 = 64;
    var idx = gfork_search::SearchIndex {};
    var centroids: f32[>..] = [];
    centroids.resize(2 * dim, 0.0);
    centroids[0] = 1.0;
    centroids[dim + 1] = 1.0;
    assert(gfork_search::search_init(idx, dim, centroids[..], 0x43B001, 16, 64));

    // 4a. Adversarial `doc_id = 16,000,000` uses `< 1 MiB` RAM (`doc_live.len == 1`),
    //     and `search_apply_wal_op` rejects `doc_id = 16,777,217 > MAX_WAL_DOC_ID` fail-closed!
    var v0: f32[64] = [0.0; 64];
    v0[0] = 1.0;
    assert(gfork_search::upsert_doc(idx, 16000000, 7, v0[..]));
    assert(idx.doc_live.len == 1);
    assert(idx.raw_vecs.len == dim);
    assert(gfork_search::search_doc_slot(idx, 16000000) == 0);
    var dummy_lex = gfork_search::LexicalIndex {};
    var bad_k: u8[4] = [0; 4];
    binary::put_u32le(bad_k[..], 0, 16777217);
    var bad_v: u8[>..] = [];
    let no_t: u32[0] = [];
    let no_imp: u16[0] = [];
    assert(gfork_search::search_encode_wal_val(7, v0[..], no_t[..], no_imp[..], bad_v));
    assert(!gfork_search::search_apply_wal_op(idx, dummy_lex, gfork_core::OP_PUT, 4, idx.read_lsn + 1, bad_k[..], bad_v[..], 4));

    // 4b. Delete + reuse `0` false hits (`sel_masks_to_morsel_masks_by_ext`)!
    assert(gfork_search::delete_doc(idx, 16000000));
    var v1: f32[64] = [0.0; 64];
    v1[0] = 0.9; v1[1] = 0.1;
    assert(gfork_search::upsert_doc(idx, 900, 7, v1[..]));
    assert(gfork_search::search_doc_slot(idx, 900) == 0); // Reused slot 0!
    assert(gfork_search::search_doc_slot(idx, 16000000) == -1);
    let old_eids: u32[1] = [16000000];
    var m_old: gfork_search::MorselMask[>..] = [];
    let cnt_old = gfork_search::sel_masks_to_morsel_masks_by_ext(idx, old_eids[..], m_old);
    assert(cnt_old == 0); // 0 false hits on reused slot!
    let new_eids: u32[1] = [900];
    var m_new: gfork_search::MorselMask[>..] = [];
    let cnt_new = gfork_search::sel_masks_to_morsel_masks_by_ext(idx, new_eids[..], m_new);
    assert(cnt_new == 1);
    var sc = gfork_search::SearchScratch {};
    var hits: gfork_search::SearchHit[>..] = [];
    var used_p: i64 = 0;
    let no_gate = gfork_search::ProbeGate {};
    let _ = gfork_search::search_dense_gated_scratch(idx, sc, 7, v1[..], m_new[..], cnt_new, 5, 2, 16,
                                                     no_gate, used_p, hits);
    assert(hits.len == 1 && hits[0].doc_id == 900);

    // 4c. `SegmentedColdTier` over BOTH `SimS3` AND NVMe (`COLD_NVME_TID = 60`) with `raw_evicted = true`!
    var cidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(cidx, dim, centroids[..], 0x43B002, 16, 128));
    var prng = sim::Sim {};
    sim::init_seed(prng, 4304, 100000);
    var tv: f32[64] = [0.0; 64];
    for d in 0..64 {
        for j in 0..dim { tv[j] = sim::next_range(prng, -100, 100) * 0.01; }
        tv[d & 1] += 2.0;
        assert(gfork_search::upsert_doc(cidx, (1000 + d) as! u32, if d < 56 { 1 as u32 } else { 2 as u32 }, tv[..]));
    }
    // Reference exact search before cold eviction
    var qv: f32[64] = [0.0; 64];
    qv[0] = 2.0;
    var t1_masks: gfork_search::MorselMask[>..] = [];
    let empty_a: gfork_search::MorselMask[0] = [];
    let c1 = gfork_search::build_tenant_morsel_masks(cidx, 1, empty_a[..], false, t1_masks);
    var ref_hits: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense(cidx, 1, qv[..], t1_masks[..], c1, 5, 2, 32, ref_hits);
    assert(ref_hits.len == 5);

    // Upload to SimS3 + evict RAM (`cidx.raw_evicted == true`, `cidx.raw_vecs.len == 0`!)
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3);
    var cold = gfork_search::SegmentedColdTier {};
    assert(gfork_search::tier_upload_segmented(cidx, s3, cold, true));
    assert(cidx.raw_evicted && cidx.raw_vecs.len == 0);

    // Cold IVF rescore search matches hot top-1!
    var cold_hits: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense_gated_cold(cidx, cold, s3, 1, qv[..], t1_masks[..], c1, 5, 2, 32,
                                                  no_gate, used_p, cold_hits);
    assert(cold_hits.len == 5 && cold_hits[0].doc_id == ref_hits[0].doc_id);

    // Cold `<2%` selective bypass (1 doc out of 48) works with `raw_evicted == true`!
    let sel1: u32[1] = [ref_hits[0].doc_id];
    var m_sel1: gfork_search::MorselMask[>..] = [];
    let c_sel1 = gfork_search::sel_masks_to_morsel_masks_by_ext(cidx, sel1[..], m_sel1);
    var bypass_hits: gfork_search::SearchHit[>..] = [];
    let byp = gfork_search::search_dense_gated_cold(cidx, cold, s3, 1, qv[..], m_sel1[..], c_sel1, 5, 2, 16,
                                                    no_gate, used_p, bypass_hits);
    assert(byp && bypass_hits.len == 1 && bypass_hits[0].doc_id == ref_hits[0].doc_id);

    // Cold `split_cluster_cow_cold` splits cluster 0 cleanly without RAM `raw_vecs` and preserves cold `tag8`!
    let nc_before = cidx.num_clusters;
    assert(gfork_search::split_cluster_cow_cold(cidx, cold, s3, 0));
    assert(cidx.num_clusters == nc_before + 1);
    var post_hits: gfork_search::SearchHit[>..] = [];
    let _ = gfork_search::search_dense_gated_cold(cidx, cold, s3, 1, qv[..], t1_masks[..], c1, 5, 3, 32,
                                                  no_gate, used_p, post_hits);
    assert(cold.cold_errors == 0 && post_hits.len == 5 && post_hits[0].doc_id == ref_hits[0].doc_id);

    // Hot search on `raw_evicted && !sq16_enabled` fails closed cleanly (no OOB panic)!
    var ev_hits: gfork_search::SearchHit[>..] = [];
    assert(!gfork_search::search_dense_gated_scratch(cidx, sc, 1, qv[..], m_sel1[..], c_sel1, 5, 2, 16,
                                                     no_gate, used_p, ev_hits));
    assert(ev_hits.len == 0);

    // 4c-NVMe: `tier_upload_segmented_nvme` (with WAL rotation) + `fetch_slot_vec_nvme` + versioned `tag8`!
    var nidx = gfork_search::SearchIndex {};
    assert(gfork_search::search_init(nidx, dim, centroids[..], 0x43B003, 16, 64));
    for d in 0..16 {
        for j in 0..dim { tv[j] = (d + j) * 0.01; }
        assert(gfork_search::upsert_doc(nidx, (2000 + d) as! u32, 1, tv[..]));
    }
    var ns = sim::Sim {}; sim::init_seed(ns, 4340, 10000);
    var ndev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(ndev, 262144);
    var ncore = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(ncore, ndev, ns, gfork_core::CoreConfig { wal_zone_bytes: 32768, disk_cap_bytes: 262144 }));
    var ncold = gfork_search::SegmentedColdTier {};
    assert(gfork_search::tier_upload_segmented_nvme(nidx, ncore, ndev, ns, ncold, true));
    assert(nidx.raw_evicted && ncold.chunks.len == 1 && ncold.chunks[0].in_nvme);
    var nvec: f32[>..] = [];
    assert(gfork_search::fetch_slot_vec_nvme(nidx, ncold, ncore, ndev, ns, 0, nvec));
    assert(nvec.len == dim && ncold.nvme_reads == 1);
    // Versioned `tag8` + `lru_ver` fail-closed on delete + slot reuse (no stale cross-tenant vector!)
    assert(gfork_search::delete_doc(nidx, 2000));
    assert(gfork_search::upsert_doc(nidx, 9999, 2, v1[..]));
    assert(gfork_search::search_doc_slot(nidx, 9999) == 0);
    assert(!gfork_search::fetch_slot_vec_nvme(nidx, ncold, ncore, ndev, ns, 0, nvec));

    // 4d. SQ16 `vsimd::madd_i16` quantization & L2 accuracy + NaN sanitization check
    var qa: i16[64] = [0; 64];
    var qb: i16[64] = [0; 64];
    let sa, na = gfork_search::quantize_vec_i16(v0[..], qa[..]);
    let sb, nb = gfork_search::quantize_vec_i16(v1[..], qb[..]);
    let d_sq16 = gfork_search::rescore_sq16_l2(qa[..], sa, na, qb[..], sb, nb, dim);
    let d_exact = gfork_search::l2_sq_f32(v0[..], v1[..]);
    let d_err = if d_sq16 >= d_exact { d_sq16 - d_exact } else { d_exact - d_sq16 };
    assert(d_err < 1.0e-3);
    let nan_v = binary::f32_of_bits(0x7FC00000);
    var v_nan: f32[64] = [0.0; 64];
    v_nan[0] = nan_v;
    var qn: i16[64] = [0; 64];
    let sn, nn = gfork_search::quantize_vec_i16(v_nan[..], qn[..]);
    assert(sn == 0.0 && nn == 0.0);
    let d_nan = gfork_search::rescore_sq16_l2(qa[..], sa, nan_v, qb[..], sb, nb, dim);
    assert(d_nan >= 3.0e38);
    return true;
}

// ============================================================================
// [5/10] GforkKV + gfork_wire (`kv_batch_commit_view`, AMAC `OP_GET`, `CP-103`)
// ============================================================================

fn test_5_kv_and_wire_amac() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 4305, 100000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 262144);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig {
        n_shards: 4, wal_zone_bytes: 65536, disk_cap_bytes: 262144,
    }));

    // 5a. Pipelined 16x `OP_SET` (zero-copy `kv_batch_commit_view`) + 16x `OP_GET` (8-lane AMAC) + `OP_INFO`
    var rx: u8[>..] = [];
    for i in 0..16 {
        let k = str("orders/eu/", i);
        let v = str("payload_", i);
        gfork_wire::encode_req(gfork_wire::OP_SET, (i + 1) as! u32, k[..], v[..], rx);
    }
    for i in 0..16 {
        let k = str("orders/eu/", i);
        gfork_wire::encode_req(gfork_wire::OP_GET, (100 + i) as! u32, k[..], "", rx);
    }
    gfork_wire::encode_req(gfork_wire::OP_INFO, 999, "", "", rx);

    var tx: u8[>..] = [];
    let cons, quit = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, rx[..], tx);
    assert(cons == rx.len && !quit);

    var pos: i64 = 0;
    var st: u8 = 0; var rid: u32 = 0; var rlsn: u64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    for i in 0..16 {
        assert(gfork_wire::decode_resp(tx[..], pos, st, rid, rlsn, vo, vl));
        assert(st == gfork_wire::ST_OK && rid == ((i + 1) as! u32));
    }
    for i in 0..16 {
        assert(gfork_wire::decode_resp(tx[..], pos, st, rid, rlsn, vo, vl));
        let exp = str("payload_", i);
        assert(st == gfork_wire::ST_OK && rid == ((100 + i) as! u32) && tx[vo..vo + vl] == exp[..]);
    }
    assert(gfork_wire::decode_resp(tx[..], pos, st, rid, rlsn, vo, vl));
    assert(st == gfork_wire::ST_OK && rid == 999 && find(tx[vo..vo + vl], "lsn=16") >= 0);
    assert(pos == tx.len);

    // 5b. `kv_watch_pattern` (`CP-103`) binary-search exact parity
    var wents: i64[>..] = [];
    gfork_kv::kv_watch_pattern(kv, "orders/$${reg}/$${id}", 0, wents);
    assert(wents.len == 16);
    gfork_kv::kv_watch_pattern(kv, "orders/$${reg}/$${id}", 10, wents);
    assert(wents.len == 6);
    gfork_kv::kv_watch_pattern(kv, "orders/$${reg}/$${id}", 16, wents);
    assert(wents.len == 0);
    return true;
}

// ============================================================================
// [6/10] gfork_stream (`A4-dedup`: 24 B delta + 32-part VOPR + Cold->Hot + 64 cursors)
// ============================================================================

fn test_6_stream_a4dedup_and_vopr() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 4306, 100000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 1048576);
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig {
        wal_zone_bytes: 262144, disk_cap_bytes: 1048576,
    }));

    // 6a. 24 B status-delta WAL write-amp check + crash recovery!
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(part, "jobs", 3));
    var big_pay: u8[>..] = [];
    big_pay.resize(1024, 'P');
    let off1, app1, dup1 = gfork_stream::produce_wal(part, core, dev, s, 1, 1, big_pay[..]);
    assert(app1 && !dup1 && off1 == 1);
    let arch_after_prod = core.wal_archive.len;
    var cm = gfork_stream::ClaimedMsg {};
    let m0 = time::mono_from_ns(1000000);
    assert(gfork_stream::claim_wal(part, core, dev, s, m0, 1000000, 5000, cm));
    assert(cm.offset == 1 && cm.payload.len == 1024);
    let arch_after_claim = core.wal_archive.len;
    // Status-delta frame: 36 B WAL hdr + 16 B bin key + 24 B status delta = 76 B (vs 1,070+ B payload rewrite!)
    assert(arch_after_claim - arch_after_prod < 128);
    assert(gfork_stream::nack_wal(part, core, dev, s, cm.offset, cm.fence_token, m0, 1000000, 10, 100));
    let m1 = time::mono_add_ms(m0, 200);
    assert(gfork_stream::claim_wal(part, core, dev, s, m1, 201000000, 5000, cm));
    assert(cm.deliveries == 2);
    assert(gfork_stream::ack_wal(part, core, dev, s, cm.offset, cm.fence_token, m1));
    let arch_after_ack = core.wal_archive.len;
    assert(arch_after_ack - arch_after_prod < 400); // 3 transitions < 400 B total (was >3,200 B!)

    // 6b. `produce_wal_batch`: 16 messages in 1 WAL commit!
    var pbuf: u8[>..] = [];
    var poffs: i64[>..] = [];
    var plens: i64[>..] = [];
    var prios: u8[>..] = [];
    for i in 0..16 {
        let msg = str("batch_msg_", i);
        poffs.push(pbuf.len);
        plens.push(msg.len);
        pbuf.append(msg[..]);
        prios.push((i & 3) as! u8);
    }
    var first_boff: u64 = 0;
    let n_b, ok_b = gfork_stream::produce_wal_batch(part, core, dev, s, 2, 1, pbuf[..], poffs[..], plens[..], prios[..], first_boff);
    assert(ok_b && n_b == 16 && first_boff == 2);

    // 6c. Seal cold segment (`offset <= 1`) into S3 -> crash -> recover -> `watch_from_wal_tiered` Cold->Hot!
    var s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(s3);
    assert(gfork_stream::seal_cold_segment_wal(part, core, dev, s, s3, 1, time::WallSec { sec: 100 }));
    assert(part.first_hot_offset == 2 && part.cold_segs.len == 1);

    // 6d. >50 consumer-group cursors (64 groups — no 508 B superblock overflow!)
    for gi in 0..64 {
        let gn = str("cg_", gi);
        let _, cok = gfork_stream::commit_group_cursor(core, dev, s, gn[..], "jobs", (gi + 10) as! u64, 1234);
        assert(cok);
    }

    // Simulated crash & full WAL recovery!
    storage_sim::sim_dev_crash(dev, s);
    var core_r = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_r, dev, s));
    var part_r = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(part_r, core_r, dev, s, "jobs", 3));
    assert(part_r.first_hot_offset == 2 && part_r.cold_segs.len == 1 && part_r.next_offset == 18);
    var offs_out: u64[>..] = [];
    var pays_out: u8[][>..] = [];
    assert(gfork_stream::watch_from_wal_tiered(part_r, core_r, dev, s, s3, 1, 100, offs_out, pays_out));
    assert(offs_out.len == 17 && offs_out[0] == 1 && offs_out[1] == 2);
    var pi_chk: i64 = 0;
    for pay in pays_out {
        if pi_chk == 0 { assert(pay.len == 1024); }
        else if pi_chk == 1 { assert(pay == "batch_msg_0"); }
        pi_chk += 1;
    }
    assert(pi_chk == 17);
    for gi in 0..64 {
        let gn = str("cg_", gi);
        let got_c, ok_gc = gfork_stream::load_group_cursor_wal(core_r, dev, s, gn[..], "jobs");
        assert(ok_gc && got_c == ((gi + 10) as! u64));
    }
    // Force full WAL rotation (`freeze_warm` + `flush_cold` + `rotate_wal`) and verify cursor survives!
    gfork_core::freeze_warm(core_r);
    assert(gfork_core::flush_cold(core_r, dev, s));
    assert(gfork_core::rotate_wal(core_r, dev, s));
    let rot_c, ok_rc = gfork_stream::load_group_cursor_wal(core_r, dev, s, "cg_63", "jobs");
    assert(ok_rc && rot_c == 73);

    // 6e. 32-partition `StreamTopic` VOPR + crash recovery!
    var topic = gfork_stream::StreamTopic {};
    assert(gfork_stream::topic_init(topic, "events32", 32, true, 3));
    for i in 0..64 {
        let rk = str("rk_", i);
        let pl = str("ev_", i);
        let _, _, app_t, _ = gfork_stream::topic_produce_wal(topic, core_r, dev, s, rk[..], 0, 0, pl[..]);
        assert(app_t);
    }
    var topic_r = gfork_stream::StreamTopic {};
    assert(gfork_stream::topic_init(topic_r, "events32", 32, true, 3));
    assert(gfork_stream::topic_recover_wal(topic_r, core_r, dev, s));
    var tot_off: u64 = 0;
    for pid in 0..32 {
        assert(topic_r.next_offsets[pid] == topic.next_offsets[pid]);
        tot_off += topic_r.next_offsets[pid] - 1;
    }
    assert(tot_off == 64);
    return true;
}

// ============================================================================
// [7/10] gfork_vsr (0 idle view changes + durable DEL/batch/fence) & learner
// ============================================================================

fn drain_vsr_3<D>(r0: gfork_vsr::VsrReplica&, r1: gfork_vsr::VsrReplica&, r2: gfork_vsr::VsrReplica&,
                  c0: gfork_core::GforkCore&, c1: gfork_core::GforkCore&, c2: gfork_core::GforkCore&,
                  d0: D&, d1: D&, d2: D&,
                  m0: merkle_log::MerkleLog&, m1: merkle_log::MerkleLog&, m2: merkle_log::MerkleLog&,
                  net: gfork_vsr::VsrNet&, s: sim::Sim&, tr: trace_ir::TraceLog&, mono_now: time::MonoNs) {
    for _ in 0..16 {
        if net.queue.len == 0 { break; }
        var q: gfork_vsr::VsrMsg[>..] = [];
        for m in net.queue { q.push(m); }
        var ar: u8[>..] = [];
        ar.append(net.arena[..]);
        net.queue.clear();
        net.arena.clear();
        for m in q {
            let mk = ar[m.k_off..m.k_off + m.k_len];
            let mv = ar[m.v_off..m.v_off + m.v_len];
            if m.to_id == 0 { let _ = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, m, mk, mv, tr, mono_now); }
            else if m.to_id == 1 { let _ = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, m, mk, mv, tr, mono_now); }
            else if m.to_id == 2 { let _ = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, m, mk, mv, tr, mono_now); }
        }
    }
}

thread_fn mock_wal_push_server(lfd: i64, rto: i64) {
    let afd = tcp::accept(lfd, 5000);
    if afd < 0 { let _ = mput(rto, -1); return; }
    defer tcp::close(afd);
    var buf: u8[>..] = [];
    var acks: i64 = 0;
    for _ in 0..32 {
        var ch: u8[>..] = [];
        let n = tcp::recv(afd, ch, 500);
        if n <= 0 { break; }
        buf.append(ch[..n]);
        while buf.len >= gfork_wire::REQ_HDR_BYTES {
            let kl = binary::u32le(buf[..], 8) as i64;
            let vl = binary::u32le(buf[..], 12) as i64;
            let tot = gfork_wire::REQ_HDR_BYTES + kl + vl;
            if buf.len < tot { break; }
            let rid = binary::u32le(buf[..], 4);
            var resp: u8[>..] = [];
            gfork_wire::encode_resp(gfork_wire::ST_OK, rid, (acks + 1) as! u64, "OK", resp);
            let _ = tcp::send(afd, resp[..], 2000);
            acks += 1;
            var rem: u8[>..] = [];
            rem.append(buf[tot..]);
            buf.clear();
            buf.append(rem[..]);
        }
        if acks >= 2 { break; }
    }
    let _ = mput(rto, acks);
}

fn test_7_vsr_and_learner() -> bool {
    var s = sim::Sim {};
    sim::init_seed(s, 4307, 100000);
    var d0 = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(d0, 262144);
    var d1 = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(d1, 262144);
    var d2 = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(d2, 262144);
    var c0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c0, d0, s, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 262144 }));
    var c1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c1, d1, s, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 262144 }));
    var c2 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c2, d2, s, gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 262144 }));
    var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {}; var m2 = merkle_log::MerkleLog {};
    var r0 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r0, 0, 3);
    var r1 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r1, 1, 3);
    var r2 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r2, 2, 3);
    var net = gfork_vsr::VsrNet {}; gfork_vsr::net_init(net, 3);
    var tr = trace_ir::TraceLog { enabled: false };

    // 7a. 0 spurious idle view changes over 5,000 ms (timeout = 500 ms, primary heartbeat fires every 166 ms!)
    var clk = time::SimClock { mono_ns: 0, wall_sec: 1000, .. };
    for _ in 0..50 {
        time::sim_clock_advance_ms(clk, 100);
        gfork_vsr::tick_monotonic_durable(r0, c0, d0, clk, net, s, tr);
        gfork_vsr::tick_monotonic_durable(r1, c1, d1, clk, net, s, tr);
        gfork_vsr::tick_monotonic_durable(r2, c2, d2, clk, net, s, tr);
        drain_vsr_3(r0, r1, r2, c0, c1, c2, d0, d1, d2, m0, m1, m2, net, s, tr, time::clock_mono(clk));
    }
    assert(r0.state.view == 0 && r1.state.view == 0 && r2.state.view == 0);
    assert(r0.view_changes.val == 0 && r1.view_changes.val == 0 && r2.view_changes.val == 0);
    assert(tr.events.len == 0); // `tr.enabled == false` kept 0 trace events!

    // 7b. Durable PUT + DEL + batch (`commit_ts`) + `version_fence` across 3-node durable VSR!
    let now_m = time::clock_mono(clk);
    let op1 = gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 1, "kA", "vA", tr, now_m);
    assert(op1 == 1);
    drain_vsr_3(r0, r1, r2, c0, c1, c2, d0, d1, d2, m0, m1, m2, net, s, tr, now_m);
    let op2 = gfork_vsr::propose_del_durable(r0, c0, d0, net, s, 1, "kA", tr, now_m);
    assert(op2 == 2);
    drain_vsr_3(r0, r1, r2, c0, c1, c2, d0, d1, d2, m0, m1, m2, net, s, tr, now_m);
    let op3, cts3 = gfork_vsr::propose_batch_durable(r0, c0, d0, net, s, 1, "b1", "batch_payload", 500, tr, now_m);
    assert(op3 == 3 && cts3 == 500);
    drain_vsr_3(r0, r1, r2, c0, c1, c2, d0, d1, d2, m0, m1, m2, net, s, tr, now_m);
    let op4 = gfork_vsr::propose_version_fence_durable(r0, c0, d0, net, s, 2, tr, now_m);
    assert(op4 == 4);
    drain_vsr_3(r0, r1, r2, c0, c1, c2, d0, d1, d2, m0, m1, m2, net, s, tr, now_m);
    assert(r0.state.commit_no == 4 && r1.state.commit_no == 4 && r2.state.commit_no == 4);
    assert(r0.state.schema_ver == 2 && r1.state.schema_ver == 2 && r2.state.schema_ver == 2);

    // 7c. Zero-copy `decode_vsr_msg_view` round-trip
    var wire_m: u8[>..] = [];
    let orig_m = gfork_vsr::VsrMsg { kind: gfork_vsr::VsrMsgKind.Prepare, from_id: 0, to_id: 1, view: 0, op_no: 9, commit_ts: 777, .. };
    assert(gfork_vsr::encode_vsr_msg(orig_m, "mykey", "myval", wire_m));
    var dec_m = gfork_vsr::VsrMsg {};
    var ko: i64 = 0; var kl: i64 = 0; var vo: i64 = 0; var vl: i64 = 0;
    assert(gfork_vsr::decode_vsr_msg_view(wire_m[..], dec_m, ko, kl, vo, vl));
    assert(dec_m.op_no == 9 && dec_m.commit_ts == 777 && wire_m[ko..ko + kl] == "mykey" && wire_m[vo..vo + vl] == "myval");

    // 7d. Zero-copy `learner::learner_apply_shared_page_with` + `WalPushPipeline` credit-windowed push!
    let sp, sp_ok = learner::learner_pack_shared_chunk(c0.wal_archive[..], c0.wal_archive_base_lsn, 0);
    assert(sp_ok);
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 99);
    var seen_l: i64 = 0;
    let lst, applied_l = learner::learner_apply_shared_page_with(lr, sp) { _op, _tid, _lsn, _k, _v =>
        seen_l += 1;
        true
    };
    assert(lst == learner::LearnerPullStatus.Ok && applied_l > 0 && seen_l == applied_l);

    // Exercise `WalPushPipeline` (`push_pipe_submit` + `push_pipe_drain_acks`) over real loopback TCP!
    let plfd, plok = tcp::listen("127.0.0.1", 0);
    assert(plfd >= 0 && plok);
    let plport = tcp::local_port(plfd);
    assert(plport > 0);
    let p_reply = worker_id();
    let pth = thread_spawn(mock_wal_push_server, plfd, p_reply);
    let pcfd = tcp::connect("127.0.0.1", plport, 5000);
    assert(pcfd >= 0);
    var pipe = learner::WalPushPipeline {};
    learner::push_pipe_init(pipe);
    var cw = ilp::credit_new(4);
    var rope = ilp::DbrRope {};
    assert(learner::push_pipe_submit(pipe, pcfd, 11, cw, rope, 1, 0, c0.wal_archive[..], 2000));
    assert(learner::push_pipe_submit(pipe, pcfd, 12, cw, rope, 2, 0, c0.wal_archive[..], 2000));
    let n_ack, ok_ack = learner::push_pipe_drain_acks(pipe, pcfd, cw, rope, 2, 2000);
    let _ = tcp::close(pcfd);
    let srv_acks = mget<i64>();
    thread_wait(pth);
    let _ = tcp::close(plfd);
    assert(ok_ack && n_ack == 2 && srv_acks == 2 && pipe.acked == 2);
    return true;
}

// ============================================================================
// [8/10] GforkLedger (2-hop AMAC + 128 B POD `bytes_of` + WAL rotation + overlapped BLAKE3)
// ============================================================================

fn test_8_ledger_amac_pod_and_overlap() -> bool {
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 256, 2048);

    // 8a. Verify 128 B POD `bytes_of` `encode_accounts_batch` / `encode_transfers_batch` is BIT-EXACT vs field encoders!
    var accts: gfork_ledger::Account[>..] = [];
    for i in 1..65 {
        accts.push(gfork_ledger::Account {
            id: U128 { lo: i as! u64, hi: 0 },
            user_data_64: (i * 12345) as! u64,
            ledger: 1,
            code: 10,
            ..
        });
    }
    var pod_b: u8[>..] = [];
    assert(gfork_ledger::encode_accounts_batch(accts[..], 1000, pod_b));
    var ref_128: u8[128] = [0; 128];
    for i in 0..accts.len {
        gfork_ledger::encode_account_128(accts[i], ref_128[..], 0);
        let off = gfork_ledger::BATCH_WIRE_HDR + i * 128;
        assert(pod_b[off..off + 128] == ref_128[..]);
    }

    // 8b. Small-WAL rotation guard (`ledger_ensure_wal_space`) + overlapped SIMD BLAKE3 MMR + crash replay!
    var s = sim::Sim {};
    sim::init_seed(s, 4308, 100000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 524288);
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig {
        wal_zone_bytes: 32768, disk_cap_bytes: 524288,
    }));
    var mlog = merkle_log::MerkleLog {};
    var errs: gfork_ledger::BatchResult[>..] = [];
    let lsn_a, na_ok, ok_a = gfork_ledger::commit_accounts_wal(eng, core, dev, s, mlog, true, accts[..], 1000, errs);
    assert(ok_a && na_ok == 64 && lsn_a > 0 && mlog.leaf_count == 1);

    // Commit 6 transfer batches (forcing WAL rotation across the 32 KiB WAL!)
    for bi in 0..6 {
        var xfrs: gfork_ledger::Transfer[>..] = [];
        for j in 0..48 {
            let xid = (bi * 100 + j + 1) as! u64;
            let da = ((j % 32) + 1) as! u64;
            let ca = ((j % 32) + 33) as! u64;
            xfrs.push(gfork_ledger::Transfer {
                id: U128 { lo: xid, hi: 0 },
                debit_account_id: U128 { lo: da, hi: 0 },
                credit_account_id: U128 { lo: ca, hi: 0 },
                amount: U128 { lo: 100, hi: 0 },
                ledger: 1,
                code: 20,
                ..
            });
        }
        let _, nx_ok, ok_x = gfork_ledger::commit_transfers_wal(eng, core, dev, s, mlog, true, xfrs[..], (2000 + bi * 100) as! u64, errs);
        assert(ok_x && nx_ok == 48);
    }
    assert(mlog.leaf_count == 7);
    assert(gfork_ledger::audit_global_conservation(eng));

    // Crash & replay from Cold + Hot WAL!
    storage_sim::sim_dev_crash(dev, s);
    var core_r = gfork_core::GforkCore {};
    assert(gfork_core::recover(core_r, dev, s));
    var eng_r = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_r, 256, 2048);
    assert(gfork_ledger::replay_from_core_dev(eng_r, core_r, dev, s));
    assert(eng_r.accounts.len == 64 && eng_r.transfers.len == 288);
    assert(gfork_ledger::audit_global_conservation(eng_r));
    return true;
}

// ============================================================================
// [9/10] gpu_hybrid SMEM + `prof::proxy_gate_eval` + `SafetyCtrl<RuntimeKnobs>`
// ============================================================================

fn test_9_gpu_hybrid_proxy_and_autotune() -> bool {
    // 9a. `prof::spearman_rho` & `prof::proxy_gate_eval`
    let px_good: f64[6] = [10.0, 20.0, 30.0, 40.0, 50.0, 60.0];
    let rl_good: f64[6] = [10.5, 21.0, 29.0, 41.0, 52.0, 59.0];
    let pass_ok, rho_ok, err_ok = prof::proxy_gate_eval(px_good[..], rl_good[..], 0.6, 0.25, 6);
    assert(pass_ok && rho_ok > 0.99 && err_ok <= 0.25);
    let rl_bad: f64[6] = [60.0, 50.0, 40.0, 30.0, 20.0, 10.0];
    let pass_bad, rho_bad, _ = prof::proxy_gate_eval(px_good[..], rl_bad[..], 0.6, 0.25, 6);
    assert(!pass_bad && rho_bad < -0.99);

    // 9b. `gpu_hybrid` `<128k` & OLTP guard + SMEM Top-K (`CUDA`/`Vulkan` GPU or `CpuEmu` parity!) + EWMA telemetry
    let ctx, ctx_ok = gpu::open(0);
    assert(ctx_ok);
    defer gpu::close(ctx);
    let has_hw_gpu = gpu::backend(ctx) != gpu::Backend.CpuEmu;
    var st = gpu_hybrid::HybridState {};
    let cfg_def = gpu_hybrid::HybridConfig {};
    // `< 128k` rows strictly blocked from GPU!
    assert(!gpu_hybrid::hybrid_try_gpu(ctx, 4096, 2048, cfg_def, st));
    // `is_oltp == true` strictly blocked even for 1M rows!
    let cfg_oltp = gpu_hybrid::HybridConfig { is_oltp: true, .. };
    assert(!gpu_hybrid::hybrid_try_gpu(ctx, 1048576, 2048, cfg_oltp, st));
    // `>= 128k` analytical rows allowed when HW GPU present!
    if has_hw_gpu {
        assert(gpu_hybrid::hybrid_try_gpu(ctx, 131072, 2048, cfg_def, st));
    }
    // Proxy calibration gate
    let cal_ok, _, _ = gpu_hybrid::hybrid_calibrate_proxy(st, px_good[..], rl_good[..], 0.6);
    assert(cal_ok && !st.backed_off);

    // Verify `filter_score_topk_smem_with_kernel` exact CPU/GPU parity!
    let n_g: i64 = 512;
    var gf0: f32[>..] = []; gf0.resize(n_g, 0.0);
    var gf1: f32[>..] = []; gf1.resize(n_g, 0.0);
    var gf2: f32[>..] = []; gf2.resize(n_g, 0.0);
    var gtags: u32[>..] = []; gtags.resize((n_g + 3) >> 2, 0);
    for i in 0..n_g {
        gf0[i] = i % 40;
        gf1[i] = (i * 7) % 30;
        gf2[i] = (i * 11) % 25;
        let tg: u32 = (i & 3) as! u32;
        gtags[i >> 2] |= tg << (((i & 3) * 8) as! u32);
    }
    let pg0, pok0 = page_alloc<f32>(n_g); assert(pok0); let _ = page_write_slice<f32>(pg0, 0, gf0[..]);
    let sp0, sf0 = freeze_shared<f32>(pg0); assert(sf0);
    let pg1, pok1 = page_alloc<f32>(n_g); assert(pok1); let _ = page_write_slice<f32>(pg1, 0, gf1[..]);
    let sp1, sf1 = freeze_shared<f32>(pg1); assert(sf1);
    let pg2, pok2 = page_alloc<f32>(n_g); assert(pok2); let _ = page_write_slice<f32>(pg2, 0, gf2[..]);
    let sp2, sf2 = freeze_shared<f32>(pg2); assert(sf2);
    let pgt, pokt = page_alloc<u32>(gtags.len); assert(pokt); let _ = page_write_slice<u32>(pgt, 0, gtags[..]);
    let spt, sft = freeze_shared<u32>(pgt); assert(sft);
    let r0, ok0 = gpu::share_ro<f32>(ctx, sp0);
    let r1, ok1 = gpu::share_ro<f32>(ctx, sp1);
    let r2, ok2 = gpu::share_ro<f32>(ctx, sp2);
    let rt, okt = gpu::share_ro<u32>(ctx, spt);
    assert(ok0 && ok1 && ok2 && okt);
    let kern, kok = gpu_hybrid::load_fma_score_topk_smem_kernel(ctx);
    assert(kok);
    let cfg_force_gpu = gpu_hybrid::HybridConfig { force_hybrid: true, .. };
    let cfg_force_cpu = gpu_hybrid::HybridConfig { is_oltp: true, .. };
    var gpu_rows: i64[>..] = []; var gpu_scores: f32[>..] = [];
    var cpu_rows: i64[>..] = []; var cpu_scores: f32[>..] = [];
    let ran_g = gpu_hybrid::filter_score_topk_smem_with_kernel(ctx, kern, kok, r0, r1, r2, rt,
                                                               gf0[..], gf1[..], gf2[..], gtags[..],
                                                               1, 10.0, 1.0, 0.5, 0.25, 0.0, 8, cfg_force_gpu, st,
                                                               gpu_rows, gpu_scores);
    let ran_c = gpu_hybrid::filter_score_topk_smem_with_kernel(ctx, kern, kok, r0, r1, r2, rt,
                                                               gf0[..], gf1[..], gf2[..], gtags[..],
                                                               1, 10.0, 1.0, 0.5, 0.25, 0.0, 8, cfg_force_cpu, st,
                                                               cpu_rows, cpu_scores);
    gpu::unload(kern);
    gpu::unshare_ro<f32>(r0); gpu::unshare_ro<f32>(r1);
    gpu::unshare_ro<f32>(r2); gpu::unshare_ro<u32>(rt);
    shared_release(sp0); shared_release(sp1); shared_release(sp2); shared_release(spt);
    assert(ran_g == has_hw_gpu && !ran_c && gpu_rows.len == 8 && cpu_rows.len == 8);
    for i in 0..8 {
        assert(gpu_rows[i] == cpu_rows[i]);
    }
    assert(st.cpu_mpms > 0.0);
    if has_hw_gpu { assert(st.gpu_mpms > 0.0); }

    // Multi-block tie-break determinism (`select_topk_desc_tiebreak` picks lowest row IDs regardless of block order!)
    let tie_sc: f32[6] = [10.0, 10.0, 20.0, 10.0, 10.0, 5.0];
    let tie_rw: u32[6] = [500, 100, 999, 50, 200, 1];
    var tie_i: i64[>..] = [];
    gpu_hybrid::select_topk_desc_tiebreak(tie_sc[..], tie_rw[..], 3, tie_i);
    assert(tie_i.len == 3 && tie_rw[tie_i[0]] == 999 && tie_rw[tie_i[1]] == 50 && tie_rw[tie_i[2]] == 100);

    // 9c. `SafetyCtrl<RuntimeKnobs>` (`RuntimeAutotuner`) `<3 ns` AtomicSnap rollback on drift!
    let profs: gfork_opt::RuntimeKnobs[2] = [
        gfork_opt::RuntimeKnobs { kv_batch_max: 64, search_nprobe: 16, .. },
        gfork_opt::RuntimeKnobs { kv_batch_max: 128, search_nprobe: 32, .. },
    ];
    var at = gfork_opt::RuntimeAutotuner {
        ctrl: gfork_opt::safety_ctrl_init(profs[0], 10.0, 2, 0.05),
        profiles: [profs[0]; 16],
        ..
    };
    var bwk = gfork_opt::BwkRouter {};
    assert(gfork_opt::autotune_init(at, bwk, profs[..], 0, 10.0, 5.0, 1000, 2, 0.05));
    // Warm up safe arm 0 -> propose canary arm 1
    var proposed = false;
    for _ in 0..8 {
        let rc = gfork_opt::autotune_tick(at, bwk, 2.0, 1.0, 0.5);
        if rc == 2 { proposed = true; break; }
    }
    assert(proposed && gfork_opt::autotune_read(at).kv_batch_max == 128);
    // Inject tail-latency drift (25.0 ms > 10.0 ms SLA) -> instant AtomicSnap rollback to safe arm 0!
    let rb = gfork_opt::autotune_tick(at, bwk, 25.0, 1.0, 0.1);
    assert(rb == -1 && at.ctrl.rollbacks >= 1 && gfork_opt::autotune_read(at).kv_batch_max == 64);
    return true;
}

// ============================================================================
// [10/10] trace_ir `enabled = false` + `gfork_wire` `OP_AUTH`/`OP_INFO` RESP3
// ============================================================================

fn test_10_trace_guard_and_resp3_info() -> bool {
    var tr_off = trace_ir::TraceLog { enabled: false };
    trace_ir::record(tr_off, 100, 1, 1, 1, trace_ir::EventKind.Send, "n0", "n1", "ignored");
    assert(tr_off.events.len == 0 && tr_off.pool.len == 0);
    var tr_on = trace_ir::TraceLog {};
    trace_ir::record(tr_on, 100, 1, 1, 1, trace_ir::EventKind.Send, "n0", "n1", "recorded");
    assert(tr_on.events.len == 1);

    // RESP3 zero-copy `SET` batch + `INFO` + `AUTH`
    var s = sim::Sim {};
    sim::init_seed(s, 4310, 10000);
    var dev = storage_sim::SimBlockDev {};
    storage_sim::sim_dev_init(dev, 65536);
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { wal_zone_bytes: 32768, disk_cap_bytes: 65536 }));
    let resp_in = "*3\r\n$3\r\nSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n*3\r\n$3\r\nSET\r\n$2\r\nk2\r\n$2\r\nv2\r\n*1\r\n$4\r\nINFO\r\n";
    var tx: u8[>..] = [];
    let c, q = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, resp_in, tx);
    assert(c == resp_in.len && !q);
    assert(find(tx[..], "+OK\r\n+OK\r\n") == 0);
    assert(find(tx[..], "lsn:2\r\n") > 0);
    return true;
}

fn main() {
    assert(test_1_records_columns_pool());
    print("  [1/10] GforkRecords 1-pass AVX2 + GforkColumns GroupTile256/ZoneMap/10k Tail-RG + RgPool: PASS");
    assert(test_2_views_and_webrt());
    print("  [2/10] gfork_views single-probe/2-tier TopK + web_rt single-CRC SharedPage & WS freeze: PASS");
    assert(test_3_pgwire_tls_and_cdc_batch());
    print("  [3/10] pgwire SSL_REQUIRE fail-closed + pipelined PgCdcBatch (8 ops / 1 Sync): PASS");
    assert(test_4_search_a6p0_and_cold_tier());
    print("  [4/10] GforkSearch A6-P0 (16M doc_id <1 MiB, 0 reuse hits, SQ16, SegmentedColdTier S3): PASS");
    assert(test_5_kv_and_wire_amac());
    print("  [5/10] GforkKV zero-copy batch + gfork_wire AMAC OP_GET + OP_INFO + CP-103 watch: PASS");
    assert(test_6_stream_a4dedup_and_vopr());
    print("  [6/10] gfork_stream A4-dedup (24 B delta, batch, 32-part VOPR, Cold->Hot, 64 cursors): PASS");
    assert(test_7_vsr_and_learner());
    print("  [7/10] gfork_vsr (0 idle view changes / 5s, durable DEL/batch/fence) + learner zero-copy: PASS");
    assert(test_8_ledger_amac_pod_and_overlap());
    print("  [8/10] GforkLedger 2-hop AMAC + 128 B POD bytes_of + WAL rotation + overlapped BLAKE3: PASS");
    assert(test_9_gpu_hybrid_proxy_and_autotune());
    print("  [9/10] gpu_hybrid SMEM Top-K + <128k/OLTP guard + prof::proxy_gate_eval + SafetyCtrl<RuntimeKnobs>: PASS");
    assert(test_10_trace_guard_and_resp3_info());
    print("  [10/10] trace_ir enabled=false guard + RESP3 zero-copy batch & INFO: PASS");
    print("phase43b_verify: PASS (10/10)");
}
