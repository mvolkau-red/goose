// Stage 34B: Head-to-Head `GforkKV` vs Vendored SQLite 3.49.1 WAL + TCP Pipeline Benchmark
// (`bench/gfork_kv/compare.goose`).
//
// Measures with `stdlib/prof.goose` Muratori-style `repeat_test` (`rdtscp` cycles, GB/s,
// page faults, Linux PMU IPC/brmiss/llcmiss, and `--save-baseline`/`--baseline` CI gates):
//   1. Embedded YCSB Point Reads (Hot RAM): `GforkKV` zero-copy `kv_get_view` vs SQLite 3.49.1 WAL
//   2. Embedded Batched Index Gather `kv_mget_indices` (8-in-flight `ilp::prefetch_pipeline` MLP)
//   3. Ordered Range Scan (`select`/cmov binary search) vs SQLite 3.49.1 B-Tree range query
//   4. Pipelined `#bits` Binary Wire vs RESP3 (P16 batches)
//   5. Evicted Cold `O_DIRECT` BLAKE3-256 Verified Point Reads (64 flushed keys, 4 KiB direct I/O)
import std, os, fs, sim, prof, binary, storage_sim, gfork_core, gfork_kv, gfork_wire, sqlite, blake3;

fn req(cond: bool, msg: const u8[:]) {
    if !cond { abort(msg); }
}

pure fn xor_payload_64b(v: const u8[:]) -> u64 {
    var x: u64 = 0;
    var b: i64 = 0;
    while b + 8 <= v.len {
        x ^= binary::u64le(v, b);
        b += 8;
    }
    return x;
}

fn bench_embedded_vs_sqlite(work_dir: const u8[:], n_dram_in: i64, metrics: prof::Metric[>..]&) {
    let _ = fs::make_dirs(work_dir);
    let n_keys:  i64 = 2048;
    let n_reads: i64 = 16384;

    // ---- 1. Setup GforkKV (Hot + Ordered + Cold O_DIRECT) ----
    var s = sim::Sim {};
    sim::init_seed(s, 42, 10000);
    let kv_img = str(work_dir, "/bench_kv.img");
    if file_exists(kv_img[..]) { let _ = delete_file(kv_img[..]); }
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        true,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    req(gfork_kv::kv_open_direct(kv, core, dev, s, kcfg, work_dir, kv_img[..], true), "kv_open_direct failed");

    var keys_buf: u8[>..]  = [];
    var k_offs:   i64[>..] = [];
    var k_lens:   i64[>..] = [];
    var val64:    u8[64]   = [0; 64];
    for i in 0..64 { val64[i] = ((i * 31 + 7) & 255) as! u8; }
    for i in 0..n_keys {
        let ko = keys_buf.len;
        format(keys_buf, "user:", if i < 10 { "000" } else if i < 100 { "00" } else if i < 1000 { "0" } else { "" }, i);
        let kl = keys_buf.len - ko;
        k_offs.push(ko);
        k_lens.push(kl);
        let _, _ = gfork_kv::kv_put(kv, core, dev, s, keys_buf[ko..ko + kl], val64[..]);
    }

    // ---- 2. Setup Vendored SQLite 3.49.1 WAL ----
    let sq_path = str(work_dir, "/bench_sq.db");
    if file_exists(sq_path[..]) { let _ = delete_file(sq_path[..]); }
    let db = sqlite::open(sq_path[..]);
    req(db != 0, "sqlite open failed");
    let _ = sqlite::exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; CREATE TABLE kv(k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;");
    let _ = sqlite::exec(db, "BEGIN IMMEDIATE;");
    let st_ins = sqlite::prepare(db, "INSERT INTO kv(k, v) VALUES(?, ?);");
    for i in 0..n_keys {
        let k = keys_buf[k_offs[i]..k_offs[i] + k_lens[i]];
        sqlite::stmt_reset(st_ins);
        let _ = sqlite::bind_text(st_ins, 1, k);
        let _ = sqlite::bind_text(st_ins, 2, val64[..]);
        let _ = sqlite::step(st_ins);
    }
    let _ = sqlite::exec(db, "COMMIT;");
    let st_get = sqlite::prepare(db, "SELECT v FROM kv WHERE k = ?;");
    let st_rng = sqlite::prepare(db, "SELECT k FROM kv WHERE k >= ? AND k < ? LIMIT 64;");

    // ---- Benchmark A: Hot Point Reads `[L2 2k]` touching FULL 64B payload (GforkKV zero-copy vs SQLite WAL) ----
    var sink: i64 = 0;
    let rep_kv_hot = prof::repeat_test(n_reads * 64, 12, 200, 60) {
        var acc: i64 = 0;
        for i in 0..n_reads {
            let idx = (i * 131) & (n_keys - 1);
            let k = keys_buf[k_offs[idx]..k_offs[idx] + k_lens[idx]];
            let v, hit = gfork_kv::kv_get_view(kv, k);
            if hit && v.len > 0 {
                // Touch ALL 64B (8x8B u64le) so value payload DRAM/L2 traffic is real on both engines.
                acc += v.len + ((xor_payload_64b(v) & 255) as i64);
            }
        }
        sink += acc;
    };
    var sq_out: u8[>..] = [];
    let rep_sq_hot = prof::repeat_test(n_reads * 64, 8, 200, 30) {
        var acc: i64 = 0;
        for i in 0..n_reads {
            let idx = (i * 131) & (n_keys - 1);
            let k = keys_buf[k_offs[idx]..k_offs[idx] + k_lens[idx]];
            sqlite::stmt_reset(st_get);
            let _ = sqlite::bind_text(st_get, 1, k);
            if sqlite::step(st_get) == 1 {
                sq_out.clear();
                sqlite::col_text(st_get, 0, sq_out);
                acc += sq_out.len + ((xor_payload_64b(sq_out[..]) & 255) as i64);
            }
        }
        sink += acc;
    };

    // ---- Benchmark B: 8-in-flight MLP Batched `mget` rotating 64 distinct 16-key batches across the full keyspace! ----
    var batch_kbuf: u8[>..]  = [];
    var batch_offs: i64[>..] = [];
    var batch_lens: i64[>..] = [];
    let n_rot_batches: i64 = 64;
    for b_idx in 0..n_rot_batches {
        for j in 0..16 {
            let idx = ((b_idx * 16 + j) * 97) & (n_keys - 1);
            let bo = batch_kbuf.len;
            batch_kbuf.append(keys_buf[k_offs[idx]..k_offs[idx] + k_lens[idx]]);
            batch_offs.push(bo);
            batch_lens.push(k_lens[idx]);
        }
    }
    var mget_out: i64[>..] = [];
    let rep_kv_mget = prof::repeat_test(1024 * 16 * 16, 12, 200, 60) {
        var acc: i64 = 0;
        for bi in 0..1024 {
            let rb = (bi & (n_rot_batches - 1)) * 16;
            gfork_kv::kv_mget_indices(kv, batch_kbuf[..], batch_offs[rb..(rb + 16)], batch_lens[rb..(rb + 16)], mget_out);
            acc += mget_out.len;
        }
        sink += acc;
    };

    // ---- Benchmark A2 (`54A-ANTI-OVERFIT-BENCH-GATE` V1): DRAM-Tier (`N=262,144` keys, >24 MiB) Random vs Seq 64B Reads ----
    let n_dram: i64 = n_dram_in;
    let dram_img = str(work_dir, "/bench_kv_dram.img");
    if file_exists(dram_img[..]) { let _ = delete_file(dram_img[..]); }
    var ddev = storage_sim::DirectIoRing {};
    var dcore = gfork_core::GforkCore {};
    var dkv = gfork_kv::GforkKV {};
    let dcfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.Volatile,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    req(gfork_kv::kv_open_direct(dkv, dcore, ddev, s, dcfg, work_dir, dram_img[..], true), "dram kv_open_direct failed");
    let t_dprep0 = clock_ns();
    var dkeys_buf: u8[>..]  = [];
    var dk_offs:   i64[>..] = [];
    var dk_lens:   i64[>..] = [];
    for i in 0..n_dram {
        let ko = dkeys_buf.len;
        format(dkeys_buf, "d:", i);
        let kl = dkeys_buf.len - ko;
        dk_offs.push(ko);
        dk_lens.push(kl);
        let _, _ = gfork_kv::kv_put(dkv, dcore, ddev, s, dkeys_buf[ko..ko + kl], val64[..]);
    }
    let dram_prep_ns = (clock_ns() - t_dprep0) as f64;
    let exp_xor64 = xor_payload_64b(val64[..]);
    var dram_hits: i64 = 0;
    var dram_bad:  i64 = 0;
    var pr_chk:    u64 = 0x9E3779B97F4A7C15;
    for _ in 0..n_reads {
        pr_chk = pr_chk * 6364136223846793005 + 1442695040888963407;
        let idx = ((pr_chk >> 32) as i64) & (n_dram - 1);
        let k = dkeys_buf[dk_offs[idx]..dk_offs[idx] + dk_lens[idx]];
        let v, hit = gfork_kv::kv_get_view(dkv, k);
        if hit && v.len == 64 && xor_payload_64b(v) == exp_xor64 { dram_hits += 1; } else { dram_bad += 1; }
    }
    let dram_parity_ok = dram_hits == n_reads && dram_bad == 0;
    req(dram_parity_ok, "DRAM 262k kv_get_view parity mismatch!");
    var seq_base: i64 = 0;
    let rep_kv_dram_seq = prof::repeat_test(n_reads * 64, 8, 200, 30) {
        var acc: i64 = 0;
        let sb = seq_base;
        seq_base = (seq_base + n_reads) & (n_dram - 1);
        for i in 0..n_reads {
            let idx = (sb + i) & (n_dram - 1);
            let k = dkeys_buf[dk_offs[idx]..dk_offs[idx] + dk_lens[idx]];
            let v, hit = gfork_kv::kv_get_view(dkv, k);
            if hit && v.len > 0 { acc += v.len + ((xor_payload_64b(v) & 255) as i64); }
        }
        sink += acc;
    };
    var pr_dram: u64 = 0x9E3779B97F4A7C15;
    let rep_kv_dram = prof::repeat_test(n_reads * 64, 8, 200, 30) {
        var acc: i64 = 0;
        var pr = pr_dram;
        for _ in 0..n_reads {
            pr = pr * 6364136223846793005 + 1442695040888963407;
            let idx = ((pr >> 32) as i64) & (n_dram - 1);
            let k = dkeys_buf[dk_offs[idx]..dk_offs[idx] + dk_lens[idx]];
            let v, hit = gfork_kv::kv_get_view(dkv, k);
            if hit && v.len > 0 { acc += v.len + ((xor_payload_64b(v) & 255) as i64); }
        }
        pr_dram = pr;
        sink += acc;
    };
    storage_sim::direct_close(ddev);

    // ---- Benchmark C: Ordered Range Scan (`select`/cmov vs SQLite B-Tree) ----
    var rng_out: i64[>..] = [];
    let rep_kv_rng = prof::repeat_test(1024 * 64, 12, 200, 60) {
        var acc: i64 = 0;
        for _ in 0..1024 {
            gfork_kv::kv_scan_range(kv, "user:0500", "user:0564", 64, rng_out);
            acc += rng_out.len;
        }
        sink += acc;
    };
    let rep_sq_rng = prof::repeat_test(1024 * 64, 8, 200, 30) {
        var acc: i64 = 0;
        for _ in 0..1024 {
            sqlite::stmt_reset(st_rng);
            let _ = sqlite::bind_text(st_rng, 1, "user:0500");
            let _ = sqlite::bind_text(st_rng, 2, "user:0564");
            while sqlite::step(st_rng) == 1 { acc += 1; }
        }
        sink += acc;
    };

    // ---- Benchmark D: Pipelined Wire Dispatch (P16 `#bits` binary vs P16 RESP3) ----
    var bin_p16:  u8[>..] = [];
    var resp_p16: u8[>..] = [];
    for j in 0..16 {
        let idx = (j * 53) & (n_keys - 1);
        let k = keys_buf[k_offs[idx]..k_offs[idx] + k_lens[idx]];
        gfork_wire::encode_req(gfork_wire::OP_GET, j as! u32, k, "", bin_p16);
        format(resp_p16, "*2\r\n$3\r\nGET\r\n$", k.len, "\r\n");
        resp_p16.append(k);
        resp_p16.append("\r\n");
    }
    var tx_buf: u8[>..] = [];
    let rep_wire_p16 = prof::repeat_test(1024 * 16 * 64, 12, 200, 60) {
        var acc: i64 = 0;
        for _ in 0..1024 {
            tx_buf.clear();
            let c, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, bin_p16[..], tx_buf);
            acc += c;
        }
        sink += acc;
    };
    let rep_resp_p16 = prof::repeat_test(1024 * 16 * 64, 12, 200, 60) {
        var acc: i64 = 0;
        for _ in 0..1024 {
            tx_buf.clear();
            let c, _ = gfork_wire::dispatch_resp3_pipeline(kv, core, dev, s, resp_p16[..], tx_buf);
            acc += c;
        }
        sink += acc;
    };

    // ---- Benchmark E: Cold O_DIRECT BLAKE3-Verified Reads (evicted from Hot RAM) + Durable Writes (p50/p99 + BLAKE3 parity) ----
    let cold_img = str(work_dir, "/bench_kv_cold.img");
    if file_exists(cold_img[..]) { let _ = delete_file(cold_img[..]); }
    var cdev = storage_sim::DirectIoRing {};
    var ccore = gfork_core::GforkCore {};
    var ckv = gfork_kv::GforkKV {};
    let ccfg = gfork_kv::KvConfig {
        n_shards:       4,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 262144,
    };
    req(gfork_kv::kv_open_direct(ckv, ccore, cdev, s, ccfg, work_dir, cold_img[..], true), "cold kv_open_direct failed");
    var kv_w_us: f64[>..] = [];
    var sq_w_us: f64[>..] = [];
    let _ = sqlite::exec(db, "PRAGMA synchronous=FULL;");
    let st_upd = sqlite::prepare(db, "INSERT OR REPLACE INTO kv(k, v) VALUES(?, ?);");
    for i in 0..64 {
        let k = keys_buf[k_offs[i]..k_offs[i] + k_lens[i]];
        let tw0 = clock_ns();
        let _, cok = gfork_kv::kv_put(ckv, ccore, cdev, s, k, val64[..]);
        kv_w_us.push((clock_ns() - tw0) / 1e3);
        req(cok, "cold kv_put failed");
        let ts0 = clock_ns();
        let _ = sqlite::exec(db, "BEGIN IMMEDIATE;");
        sqlite::stmt_reset(st_upd);
        let _ = sqlite::bind_text(st_upd, 1, k);
        let _ = sqlite::bind_text(st_upd, 2, val64[..]);
        let _ = sqlite::step(st_upd);
        let _ = sqlite::exec(db, "COMMIT;");
        sq_w_us.push((clock_ns() - ts0) / 1e3);
    }
    let kv_ws = prof::summarize(kv_w_us[..]);
    let sq_ws = prof::summarize(sq_w_us[..]);
    req(gfork_kv::kv_flush_cold(ckv, ccore, cdev, s, true), "cold kv_flush_cold failed");
    // BLAKE3 byte-for-byte parity check across ALL 64 durable keys between GforkKV cold O_DIRECT and SQLite WAL!
    var h_kv = blake3::Hasher {};
    var h_sq = blake3::Hasher {};
    var cold_out: u8[>..] = [];
    for i in 0..64 {
        let k = keys_buf[k_offs[i]..k_offs[i] + k_lens[i]];
        let f, ok = gfork_kv::kv_get(ckv, ccore, cdev, s, k, cold_out);
        req(ok && f, "cold parity read failed");
        blake3::update(h_kv, cold_out[..]);
        sqlite::stmt_reset(st_get);
        let _ = sqlite::bind_text(st_get, 1, k);
        req(sqlite::step(st_get) == 1, "sqlite parity read failed");
        sq_out.clear();
        sqlite::col_text(st_get, 0, sq_out);
        blake3::update(h_sq, sq_out[..]);
    }
    var d_kv: u8[32] = [0; 32];
    var d_sq: u8[32] = [0; 32];
    blake3::finalize(h_kv, d_kv);
    blake3::finalize(h_sq, d_sq);
    req(d_kv[..] == d_sq[..], "BLAKE3 value parity mismatch between GforkKV and SQLite WAL!");
    let n_cold_reads: i64 = 256;
    let rep_kv_cold = prof::repeat_test(n_cold_reads * 64, 6, 150, 20) {
        var acc: i64 = 0;
        for i in 0..n_cold_reads {
            let idx = (i * 17) & 63;
            let k = keys_buf[k_offs[idx]..k_offs[idx] + k_lens[idx]];
            let f, ok = gfork_kv::kv_get(ckv, ccore, cdev, s, k, cold_out);
            if ok && f { acc += cold_out.len; }
        }
        sink += acc;
    };

    // Compute ops/sec metrics (higher is better)
    let kv_hot_ops = if rep_kv_hot.min_ns > 0 { (n_reads * 1e9) / rep_kv_hot.min_ns } else { 0.0 };
    let sq_hot_ops = if rep_sq_hot.min_ns > 0 { (n_reads * 1e9) / rep_sq_hot.min_ns } else { 0.0 };
    let kv_mget_ops = if rep_kv_mget.min_ns > 0 { 16384.0 * 1e9 / rep_kv_mget.min_ns } else { 0.0 };
    let kv_rng_ops = if rep_kv_rng.min_ns > 0 { 1024.0 * 1e9 / rep_kv_rng.min_ns } else { 0.0 };
    let sq_rng_ops = if rep_sq_rng.min_ns > 0 { 1024.0 * 1e9 / rep_sq_rng.min_ns } else { 0.0 };
    let wire_p16_ops = if rep_wire_p16.min_ns > 0 { 16384.0 * 1e9 / rep_wire_p16.min_ns } else { 0.0 };
    let resp_p16_ops = if rep_resp_p16.min_ns > 0 { 16384.0 * 1e9 / rep_resp_p16.min_ns } else { 0.0 };
    let kv_cold_ops = if rep_kv_cold.min_ns > 0 { (n_cold_reads * 1e9) / rep_kv_cold.min_ns } else { 0.0 };
    let kv_dram_ops = if rep_kv_dram.min_ns > 0 { (n_reads * 1e9) / rep_kv_dram.min_ns } else { 0.0 };
    let mc = prof::metal_caps();
    let rf_l2 = prof::audit_roofline(mc, n_keys * 96, n_reads * 64, n_reads * 64, rep_kv_hot.min_ns);
    let rf_dram = prof::audit_roofline(mc, n_dram * 96, n_reads * 64, n_reads * 64, rep_kv_dram.min_ns);

    var rep_txt: u8[>..] = [];
    prof::format_rep(rep_txt, "gfork_kv_l2_get  ", rep_kv_hot);
    prof::format_rep(rep_txt, "gfork_kv_dram_get", rep_kv_dram);
    prof::format_rep(rep_txt, "sqlite3_wal_get  ", rep_sq_hot);
    prof::format_rep(rep_txt, "gfork_kv_mget_mlp", rep_kv_mget);
    prof::format_rep(rep_txt, "gfork_kv_range64 ", rep_kv_rng);
    prof::format_rep(rep_txt, "sqlite3_range64  ", rep_sq_rng);
    prof::format_rep(rep_txt, "wire_bits_p16    ", rep_wire_p16);
    prof::format_rep(rep_txt, "wire_resp3_p16   ", rep_resp_p16);
    prof::format_rep(rep_txt, "gfork_kv_cold_io ", rep_kv_cold);
    print(rep_txt[..]);
    print("Tiers: l2_2k=[", prof::cache_tier_name(rf_l2.tier), "] ", (rep_kv_hot.min_ns as f64) / n_reads,
          " ns/op | dram_262k=[", prof::cache_tier_name(rf_dram.tier), "] ", (rep_kv_dram.min_ns as f64) / n_reads,
          " ns/op (dram/l2=", (rep_kv_dram.min_ns as f64) / max(1, rep_kv_hot.min_ns), "x)\n");
    print("Speedups: hot_get_l2=", kv_hot_ops / max(sq_hot_ops, 1.0), "x  dram_262k_ops=", kv_dram_ops,
          "  range64=", kv_rng_ops / max(sq_rng_ops, 1.0), "x  wire_p16_vs_resp3=",
          wire_p16_ops / max(resp_p16_ops, 1.0), "x  cold_odirect_ops=", kv_cold_ops,
          "  durable_write_p50_us(kv/sq)=", kv_ws.p50_val, "/", sq_ws.p50_val,
          "  durable_write_p99_us(kv/sq)=", kv_ws.p99_val, "/", sq_ws.p99_val,
          "  blake3_parity=EXACT  (sink=", sink, ")\n");
    let dram_cliff = (rep_kv_dram.min_ns as f64) / max(1, rep_kv_dram_seq.min_ns);
    var bcard_out: u8[>..] = [];
    let _ = prof::emit_bench_card_jsonl(bcard_out, prof::BenchCard {
        bench_name:         "gfork_kv_dram_get_view",
        mechanism_tag:      "swisstable_zero_copy_kv_get_view_64b_payload",
        scope_tag:          "[DRAM/L3 random vs seq 64B payload; conservative speedup vs L2 SQLite WAL]",
        when_rival_wins:    "SQLite wins on ad-hoc SQL joins/secondary indexes and multi-process file-locked reads without a server; DRAM 262k random lookups are ~2-6x slower than L2-resident 2k keys.",
        mem_tier:           rf_dram.tier,
        phys_gbps:          rf_dram.phys_gbps,
        logical_gbps:       rf_dram.logical_gbps,
        roofline_pct:       rf_dram.roofline_pct,
        prep_ns:            dram_prep_ns,
        exec_ns:            rep_kv_dram.min_ns,
        perturbation_cliff: dram_cliff,
        rival_speedup:      kv_dram_ops / max(sq_hot_ops, 1.0),
        physics_ok:         rf_dram.passed,
        perturbation_ok:    dram_cliff <= 3.0,
        parity_ok:          d_kv[..] == d_sq[..] && dram_parity_ok,
    });
    print(bcard_out[..]);

    metrics.push(prof::Metric { name: "gfork_kv_hot_get_ops", unit: "ops/s", value: kv_hot_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "gfork_kv_dram_get_ops", unit: "ops/s", value: kv_dram_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "sqlite3_wal_get_ops", unit: "ops/s", value: sq_hot_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "gfork_kv_mget_mlp_ops", unit: "ops/s", value: kv_mget_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "gfork_kv_range64_ops", unit: "ops/s", value: kv_rng_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "wire_bits_p16_ops", unit: "ops/s", value: wire_p16_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "wire_resp3_p16_ops", unit: "ops/s", value: resp_p16_ops, higher_is_better: true });
    metrics.push(prof::Metric { name: "gfork_kv_cold_io_ops", unit: "ops/s", value: kv_cold_ops, higher_is_better: true });

    sqlite::close(db);
    storage_sim::direct_close(cdev);
    storage_sim::direct_close(dev);
}

fn main() {
    let av = args();
    var av_c:     (const u8[:])[>..] = [];
    var work_dir: u8[>..]            = [];
    work_dir.append(".work/bench_gfork_kv");
    var n_dram_keys: i64 = 262144;
    var i:           i64 = 0;
    while i < av.len {
        av_c.push(av[i]);
        if av[i] == "--work-dir" && i + 1 < av.len {
            work_dir.clear();
            work_dir.append(av[i + 1]);
        } else if av[i] == "--dram-keys" && i + 1 < av.len {
            let v, ok = parse_int(av[i + 1]);
            if ok && v >= 2048 && (v & (v - 1)) == 0 { n_dram_keys = v; }
        }
        i += 1;
    }
    var base_path: u8[>..] = [];
    var save_path: u8[>..] = [];
    var max_reg:   f64     = 5.0;
    prof::parse_baseline_args(av_c[..], base_path, save_path, max_reg, 5.0);

    var metrics: prof::Metric[>..] = [];
    bench_embedded_vs_sqlite(work_dir[..], n_dram_keys, metrics);

    if save_path.len > 0 {
        req(prof::save_baseline(save_path[..], metrics[..]), "save_baseline failed");
        print("Saved baseline to ", save_path[..], "\n");
    }
    if base_path.len > 0 {
        var rpt: u8[>..] = [];
        let ok = prof::check_baseline(base_path[..], metrics[..], max_reg, rpt);
        print(rpt[..]);
        req(ok, "benchmark regression detected");
    }
}
