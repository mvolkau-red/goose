// Phase 53C Interop & Tamper-Evident Rival Suite (`bench/interop/bench_interop.goose`):
//   1. `riblt` 1-RTT Set Reconciliation (`100,000` keys, `d=32` symmetric diffs) vs full-set sync
//   2. `GforkImmu` (`GforkKV` tamper_evident + BLAKE3 MMR + Ed25519 checkpoint) vs SQLite WAL + BLAKE3 chain
//   3. Zero-ETL `arrow_ipc` + `arrow_c` 204.8k-row column export throughput
//   4. `pgwire` pipelined Extended-Protocol `Bind+Execute` framing (`append_bind_exec`) throughput
import std, os, fs, sim, prof, blake3, merkle_log, storage_sim, gfork_core, gfork_kv, gfork_columns, arrow_ipc, sqlite, tls_crypto;
import gfork_pack.riblt, gfork_bridge.pgwire, gfork_bridge.arrow_c;

fn main() {
    print("=== Phase 53C Interop & Tamper-Evident Rival Suite ===\n");
    var sink: i64 = 0;

    // ---- 1. RIBLT 1-RTT Set Reconciliation (100,000 keys, d=32 diffs vs naive 800 KiB transfer) ----
    let n_keys: i64 = 100000;
    let d_diff: i64 = 16; // 16 local-only + 16 remote-only = 32 symmetric diffs
    var local_k: u64[>..] = [];
    var remote_k: u64[>..] = [];
    for i in 0..n_keys {
        let k = mix64((i + 1) as u64);
        local_k.push(k);
        remote_k.push(k);
    }
    for i in 0..d_diff {
        local_k.push(mix64((1000000 + i) as u64));
        remote_k.push(mix64((2000000 + i) as u64));
    }
    var only_l: u64[>..] = [];
    var only_r: u64[>..] = [];
    var n_syms_used: i64 = 0;
    let t_r0 = clock_ns();
    let syms_u, ok_rec = riblt::reconcile_adaptive(local_k[..], remote_k[..], only_l, only_r, 512);
    let dt_rib_ms = (clock_ns() - t_r0) / 1e6;
    n_syms_used = syms_u;
    assert(ok_rec && only_l.len == d_diff && only_r.len == d_diff);
    let rib_wire_bytes = n_syms_used * 24;
    let naive_bytes = n_keys * 8;
    print("INTEROP_RIBLT_1RTT (N=100k, d=32): ", dt_rib_ms, " ms | wire=", rib_wire_bytes,
          " B vs naive ", naive_bytes, " B (", (naive_bytes as f64) / max(rib_wire_bytes, 1), "x bandwidth cut, 100% exact)");

    // ---- 2. `GforkImmu` (tamper-evident KV + BLAKE3 MMR + Ed25519) vs SQLite WAL + SHA-256 hash chain ----
    let tmp_dir: const u8[:] = if TARGET_OS == "windows" { ".work/interop_bench" } else { "/tmp/interop_bench" };
    let _ = fs::make_dirs(tmp_dir);
    let immu_img = str(tmp_dir, "/immu.gfc");
    let sq_path = str(tmp_dir, "/immu_sq.db");
    let _ = delete_file(immu_img[..]);
    let _ = delete_file(sq_path[..]);

    let n_entries: i64 = 200;
    var s = sim::Sim {}; sim::init_seed(s, 53301, 10000); s.buggify_on = false;
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards: 2, durability: gfork_kv::Durability.QuorumSync,
        ordered: false, tamper_evident: true, wal_zone_bytes: 2097152,
    };
    assert(gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, tmp_dir, immu_img[..], true));
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    var kb: u8[>..] = [];
    var vb: u8[>..] = [];
    let t_im0 = clock_ns();
    for i in 0..n_entries {
        kb.clear(); format(kb, "audit:", i);
        vb.clear(); format(vb, "event_payload_verified_seq_", i);
        let _, ok_p = gfork_kv::kv_put(kv, core, dev, s, kb[..], vb[..]);
        assert(ok_p);
        let ld = blake3::hash(vb[..]);
        let _ = merkle_log::append_leaf_digest(mlog, ld, (i + 1) as u64);
    }
    let ckpt = merkle_log::make_checkpoint(mlog, signer, 1);
    let dt_immu_ms = (clock_ns() - t_im0) / 1e6;
    assert(merkle_log::verify_checkpoint(signer, ckpt));
    storage_sim::direct_close(dev);

    // SQLite 3.49.1 WAL (`synchronous=FULL`) + manual BLAKE3 hash chain baseline
    let db = sqlite::open(sq_path[..]);
    assert(db != 0);
    let _ = sqlite::exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE log(seq INT PRIMARY KEY, k TEXT, v TEXT, chain BLOB);");
    let st_sq = sqlite::prepare(db, "INSERT INTO log(seq, k, v, chain) VALUES(?, ?, ?, ?);");
    var prev_h: u8[32] = [0; 32];
    var chain_in: u8[>..] = [];
    let t_sq0 = clock_ns();
    for i in 0..n_entries {
        kb.clear(); format(kb, "audit:", i);
        vb.clear(); format(vb, "event_payload_verified_seq_", i);
        chain_in.clear();
        chain_in.append(prev_h[..]);
        chain_in.append(vb[..]);
        prev_h = blake3::hash(chain_in[..]);
        let _ = sqlite::exec(db, "BEGIN IMMEDIATE;");
        sqlite::stmt_reset(st_sq);
        let _ = sqlite::bind_i64(st_sq, 1, i);
        let _ = sqlite::bind_text(st_sq, 2, kb[..]);
        let _ = sqlite::bind_text(st_sq, 3, vb[..]);
        let _ = sqlite::bind_text(st_sq, 4, prev_h[..]);
        let _ = sqlite::step(st_sq);
        let _ = sqlite::exec(db, "COMMIT;");
    }
    let dt_sq_ms = (clock_ns() - t_sq0) / 1e6;
    sqlite::close(db);
    let _ = delete_file(immu_img[..]);
    let _ = delete_file(sq_path[..]);
    print("INTEROP_GFORK_IMMU (200 durable entries + MMR + Ed25519): ", dt_immu_ms,
          " ms | SQLite WAL FULL + chain: ", dt_sq_ms, " ms (speedup=", dt_sq_ms / max(dt_immu_ms, 0.01), "x)");

    // ---- 3. Arrow IPC + Zero-Copy `arrow_c` 200k-Row Export ----
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "id", gfork_columns::ColType.I64, false);
    var col_b: i64[2048] = [0; 2048];
    for rg in 0..100 {
        for r in 0..2048 { col_b[r] = rg * 2048 + r; }
        gfork_columns::push_rg_header(tbl, 2048);
        gfork_columns::append_i64_chunk(tbl, col_b[..]);
    }
    let r_ar = prof::repeat_test(204800 * 8, 8, 200, 40) {
        let ab = arrow_ipc::write_file(tbl, false);
        sink ^= ab.len;
    };
    let sp_h = arrow_c::bytes_to_shared_page("arrow_zero_copy_payload_v1");
    assert(sp_h != 0);
    shared_release<u8>(shared_from_raw<u8>(sp_h, 26));
    print("INTEROP_ARROW_EXPORT (204.8k i64 rows): ", r_ar.gb_per_sec, " GB/s (", (r_ar.min_ns as f64) / 1e6, " ms)");

    // ---- 4. `pgwire` Extended-Protocol Pipelined `Bind+Execute` Framing ----
    var pbuf: u8[>..] = [];
    let params: (const u8[:])[2] = ["user:0042", "9950"];
    let r_pg = prof::repeat_test(1024 * 64, 32, 200, 500) {
        pbuf.clear();
        for _ in 0..1024 {
            let _ = pgwire::append_bind_exec(pbuf, "s_upd", params[..], false);
        }
        sink ^= pbuf.len;
    };
    let pg_ops = (1024.0 * 1e9) / max(r_pg.min_ns, 1);
    print("INTEROP_PGWIRE_PIPELINE (1024 Bind+Exec frames): ", pg_ops / 1e6, " M frames/s (",
          (r_pg.min_ns as f64) / 1e3, " us, sink=", sink, ")");
}
