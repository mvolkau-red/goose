// Phase 53C Anti-Bench-Tricking `GforkLedger` Benchmark (`bench/gfork_ledger/bench_ledger.goose`):
// Measures 8,190-transfer batch throughput (`1.05 MiB` per batch) with:
//   1. Zipfian `s=1.1` hot-account contention + 2PC Pending/Post/Void mix (NOT just uniform!)
//   2. In-memory boot-allocated hot-table execution (8-in-flight prefetch + U128 + conservation)
//   3. Single-node durable `DirectIoRing` `O_DIRECT` + `fdatasync` WAL
//   4. Single-node durable `DirectIoRing` + BLAKE3 MMR + Ed25519 checkpoint signing
//   5. Vendored SQLite 3.49.1 WAL (`PRAGMA synchronous=FULL`) rival with EXACT per-account balance parity!
import std, os, fs, sim, math, storage_sim, gfork_core, merkle_log, tls_crypto, gfork_ledger, sqlite;

fn mk_acct(id: u64) -> gfork_ledger::Account {
    return gfork_ledger::Account { id: u128_from(id), ledger: 1, code: 1, .. };
}

fn mk_xfr(id: u64, deb: u64, crd: u64, amt: u64, flags: u16 = 0, pending_id: u64 = 0) -> gfork_ledger::Transfer {
    return gfork_ledger::Transfer {
        id: u128_from(id), debit_account_id: u128_from(deb),
        credit_account_id: u128_from(crd), amount: u128_from(amt),
        pending_id: u128_from(pending_id),
        ledger: 1, code: 1, flags: flags, ..
    };
}

// Fast deterministic Zipfian `s=1.1` sampler over `[1..n]` (concentrates ~50% traffic onto top ~20 hot accounts!).
pure fn zipf_account(seed: u64, n: i64) -> u64 {
    let u = ((mix64(seed) & 0xFFFFFF) as f64) / 16777216.0;
    // Power-law inverse CDF approximation for s = 1.1: rank = floor(n^(u^1.8)) clamped to [1..n]
    let p = pow(n, pow(u, 1.8));
    let r = (p as i64);
    if r < 1 { return 1; }
    if r > n { return n as u64; }
    return r as u64;
}

fn main() {
    let n_accounts: i64 = 10000;
    let n_batches:  i64 = 16; // 16 x 8,190 = 131,040 transfers per run
    let batch_sz = gfork_ledger::MAX_LEDGER_BATCH;
    let total_xfrs = n_batches * batch_sz;

    var accts: gfork_ledger::Account[>..] = [];
    for i in 1..n_accounts + 1 { accts.push(mk_acct(i as u64)); }

    // Pre-build 16 batches of 8,190 Zipfian `s=1.1` transfers with 2PC Pending -> Post/Void mix!
    // Every 8th pair: (tid_p) PENDING -> (tid_p + 1) POST_PENDING (75%) or VOID_PENDING (25%).
    var all_xfrs: gfork_ledger::Transfer[>..] = [];
    var exp_deb: i64[>..] = []; exp_deb.resize(n_accounts + 1, 0);
    var exp_crd: i64[>..] = []; exp_crd.resize(n_accounts + 1, 0);
    for b in 0..n_batches {
        var i: i64 = 0;
        while i < batch_sz {
            let tid = (b * batch_sz + i + 1) as u64;
            let deb = zipf_account(tid * 2654435761 + 17, n_accounts);
            var crd = zipf_account(tid * 2246822519 + 31, n_accounts);
            if crd == deb { crd = if deb == (n_accounts as u64) { 1 } else { deb + 1 }; }
            if (i & 15) == 0 && i + 1 < batch_sz {
                let do_post = ((i >> 4) & 3) != 3; // 75% post, 25% void
                all_xfrs.push(mk_xfr(tid, deb, crd, 100, gfork_ledger::XFR_FLAG_PENDING, 0));
                let fl = if do_post { gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER }
                         else { gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER };
                all_xfrs.push(mk_xfr(tid + 1, deb, crd, if do_post { 100 } else { 0 }, fl, tid));
                if do_post {
                    exp_deb[deb as i64] += 100;
                    exp_crd[crd as i64] += 100;
                }
                i += 2;
            } else {
                all_xfrs.push(mk_xfr(tid, deb, crd, 100));
                exp_deb[deb as i64] += 100;
                exp_crd[crd as i64] += 100;
                i += 1;
            }
        }
    }

    var errs: gfork_ledger::BatchResult[>..] = [];

    // 1. In-memory boot-allocated hot-table throughput (Zipfian s=1.1 + 2PC!)
    var eng_mem = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_mem, n_accounts + 1024, total_xfrs + 1024);
    assert(gfork_ledger::create_accounts_batch(eng_mem, accts[..5000], 1000000000, errs) == 5000);
    assert(gfork_ledger::create_accounts_batch(eng_mem, accts[5000..], 1001000000, errs) == 5000);
    let t0 = clock_ns();
    for b in 0..n_batches {
        let base = b * batch_sz;
        let ok_n = gfork_ledger::create_transfers_batch(eng_mem, all_xfrs[base..base + batch_sz],
                                                        (2000000000 + b * 1000000) as u64, errs);
        assert(ok_n == batch_sz && errs.len == 0);
    }
    let dt_mem_ns = clock_ns() - t0;
    assert(gfork_ledger::audit_global_conservation(eng_mem));
    // Verify exact per-account balance parity on top-64 hottest Zipf accounts!
    for aid in 1..65 {
        let aidx, _ = gfork_ledger::acct_lookup(eng_mem, u128_from(aid as u64));
        assert(aidx >= 0);
        let acc = eng_mem.accounts[aidx];
        assert(acc.debits_posted.lo == (exp_deb[aid] as u64) && acc.credits_posted.lo == (exp_crd[aid] as u64));
        assert(acc.debits_pending.lo == 0 && acc.credits_pending.lo == 0);
    }
    let tps_mem = (total_xfrs as f64) * 1e9 / dt_mem_ns;
    print("GforkLedger [in-memory Zipf(s=1.1)+2PC 8190-batch]: ", total_xfrs, " xfrs in ",
          (dt_mem_ns as f64) / 1e6, " ms -> ", tps_mem / 1e6, " M TPS (U256 conservation + top-64 balance EXACT)");

    // 2. Durable DirectIoRing O_DIRECT + fdatasync (no MMR)
    let tmp_dir: const u8[:] = if TARGET_OS == "windows" { ".work/ledger_bench_win" } else { "/tmp/gfork_ledger_bench" };
    let _ = fs::make_dirs(tmp_dir);
    let wal_path1 = str(tmp_dir, "/ledger_direct.img");
    let _ = delete_file(wal_path1[..]);

    var eng_d = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_d, n_accounts + 1024, total_xfrs + 1024);
    var core_d = gfork_core::GforkCore {};
    var dev_d = storage_sim::DirectIoRing {};
    var s = sim::Sim {};
    var mlog_d = merkle_log::MerkleLog {};
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes:          33554432,
        disk_cap_bytes:          67108864,
        max_unflushed_wal_bytes: -1,
        max_wal_archive_bytes:   4194304,
        ..
    };
    assert(gfork_core::open_direct(core_d, dev_d, s, tmp_dir, wal_path1[..], cfg, true));
    let _, na_d1, ok_ad1 = gfork_ledger::commit_accounts_wal(eng_d, core_d, dev_d, s, mlog_d, false, accts[..5000], 1000000000, errs);
    let _, na_d2, ok_ad2 = gfork_ledger::commit_accounts_wal(eng_d, core_d, dev_d, s, mlog_d, false, accts[5000..], 1001000000, errs);
    assert(ok_ad1 && ok_ad2 && na_d1 + na_d2 == n_accounts);
    let t1 = clock_ns();
    for b in 0..n_batches {
        let base = b * batch_sz;
        let _, ok_n, ok_w = gfork_ledger::commit_transfers_wal(eng_d, core_d, dev_d, s, mlog_d, false,
                                                               all_xfrs[base..base + batch_sz],
                                                               (2000000000 + b * 1000000) as u64, errs);
        assert(ok_w && ok_n == batch_sz && errs.len == 0);
    }
    let dt_dir_ns = clock_ns() - t1;
    storage_sim::direct_close(dev_d);
    assert(gfork_ledger::audit_global_conservation(eng_d));
    let tps_dir = (total_xfrs as f64) * 1e9 / dt_dir_ns;
    print("GforkLedger [DirectIoRing O_DIRECT Zipf+2PC 8190-batch]: ", total_xfrs, " xfrs in ",
          (dt_dir_ns as f64) / 1e6, " ms -> ", tps_dir / 1e6, " M TPS");

    // 3. Durable DirectIoRing + BLAKE3 MMR + Ed25519 Checkpoint
    let wal_path2 = str(tmp_dir, "/ledger_mmr.img");
    let _ = delete_file(wal_path2[..]);
    var eng_m = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_m, n_accounts + 1024, total_xfrs + 1024);
    var core_m = gfork_core::GforkCore {};
    var dev_m = storage_sim::DirectIoRing {};
    var mlog_m = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog_m);
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    assert(gfork_core::open_direct(core_m, dev_m, s, tmp_dir, wal_path2[..], cfg, true));
    let _, _, ok_am1 = gfork_ledger::commit_accounts_wal(eng_m, core_m, dev_m, s, mlog_m, true, accts[..5000], 1000000000, errs);
    let _, _, ok_am2 = gfork_ledger::commit_accounts_wal(eng_m, core_m, dev_m, s, mlog_m, true, accts[5000..], 1001000000, errs);
    assert(ok_am1 && ok_am2);
    let t2 = clock_ns();
    for b in 0..n_batches {
        let base = b * batch_sz;
        let _, ok_n, ok_w = gfork_ledger::commit_transfers_wal(eng_m, core_m, dev_m, s, mlog_m, true,
                                                               all_xfrs[base..base + batch_sz],
                                                               (2000000000 + b * 1000000) as u64, errs);
        assert(ok_w && ok_n == batch_sz && errs.len == 0);
    }
    let ckpt = merkle_log::make_checkpoint(mlog_m, signer, 1);
    let dt_mmr_ns = clock_ns() - t2;
    storage_sim::direct_close(dev_m);
    assert(merkle_log::verify_checkpoint(signer, ckpt) && gfork_ledger::audit_global_conservation(eng_m));
    let tps_mmr = (total_xfrs as f64) * 1e9 / dt_mmr_ns;
    print("GforkLedger [DirectIoRing + BLAKE3 MMR + Ed25519 Zipf+2PC]: ", total_xfrs, " xfrs in ",
          (dt_mmr_ns as f64) / 1e6, " ms -> ", tps_mmr / 1e6, " M TPS");

    // 4. External Rival: Vendored SQLite 3.49.1 WAL (`synchronous=FULL`) running 1st batch (8,190 Zipf+2PC xfrs) w/ EXACT parity!
    let sq_path = str(tmp_dir, "/ledger_sqlite.db");
    let _ = delete_file(sq_path[..]);
    let db = sqlite::open(sq_path[..]);
    assert(db != 0);
    let _ = sqlite::exec(db, "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; CREATE TABLE acct(id INT PRIMARY KEY, deb INT, crd INT) WITHOUT ROWID;");
    let _ = sqlite::exec(db, "BEGIN;");
    let st_a = sqlite::prepare(db, "INSERT INTO acct(id, deb, crd) VALUES(?, 0, 0);");
    for i in 1..n_accounts + 1 {
        sqlite::stmt_reset(st_a);
        let _ = sqlite::bind_i64(st_a, 1, i);
        let _ = sqlite::step(st_a);
    }
    let _ = sqlite::exec(db, "COMMIT;");
    let st_d = sqlite::prepare(db, "UPDATE acct SET deb = deb + ? WHERE id = ?;");
    let st_c = sqlite::prepare(db, "UPDATE acct SET crd = crd + ? WHERE id = ?;");
    let t3 = clock_ns();
    var sq_exec_xfrs: i64 = 0;
    let _ = sqlite::exec(db, "BEGIN IMMEDIATE;");
    for i in 0..batch_sz {
        let x = all_xfrs[i];
        if (x.flags & gfork_ledger::XFR_FLAG_PENDING) != 0 || (x.flags & gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER) != 0 {
            continue;
        }
        let amt = x.amount.lo as i64;
        sqlite::stmt_reset(st_d); let _ = sqlite::bind_i64(st_d, 1, amt); let _ = sqlite::bind_i64(st_d, 2, x.debit_account_id.lo as i64); let _ = sqlite::step(st_d);
        sqlite::stmt_reset(st_c); let _ = sqlite::bind_i64(st_c, 1, amt); let _ = sqlite::bind_i64(st_c, 2, x.credit_account_id.lo as i64); let _ = sqlite::step(st_c);
        sq_exec_xfrs += 1;
    }
    let _ = sqlite::exec(db, "COMMIT;");
    let dt_sq_ns = max(1, clock_ns() - t3);
    // Exact SQLite balance parity against batch-0 GforkLedger!
    var eng_b0 = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_b0, n_accounts + 1024, batch_sz + 1024);
    assert(gfork_ledger::create_accounts_batch(eng_b0, accts[..5000], 1000000000, errs) == 5000);
    assert(gfork_ledger::create_accounts_batch(eng_b0, accts[5000..], 1001000000, errs) == 5000);
    assert(gfork_ledger::create_transfers_batch(eng_b0, all_xfrs[..batch_sz], 2000000000, errs) == batch_sz);
    let st_chk = sqlite::prepare(db, "SELECT deb, crd FROM acct WHERE id = ?;");
    for aid in 1..65 {
        sqlite::stmt_reset(st_chk); let _ = sqlite::bind_i64(st_chk, 1, aid);
        assert(sqlite::step(st_chk) == 1);
        let sd = sqlite::col_i64(st_chk, 0);
        let sc = sqlite::col_i64(st_chk, 1);
        let bidx, _ = gfork_ledger::acct_lookup(eng_b0, u128_from(aid as u64));
        assert(bidx >= 0);
        let acc = eng_b0.accounts[bidx];
        assert(acc.debits_posted.lo == (sd as u64) && acc.credits_posted.lo == (sc as u64));
    }
    sqlite::close(db);
    let tps_sq = (sq_exec_xfrs as f64) * 1e9 / dt_sq_ns;
    print("SQLite 3.49.1 WAL [FULL, posted-only 1-batch, ", sq_exec_xfrs, " executed xfrs]: ",
          (dt_sq_ns as f64) / 1e6, " ms -> ", tps_sq / 1e3, " k TPS (GforkLedger DirectIoRing is ",
          tps_dir / max(tps_sq, 1.0), "x faster, top-64 balances BIT-EXACT)");

    let _ = delete_file(wal_path1[..]);
    let _ = delete_file(wal_path2[..]);
    let _ = delete_file(sq_path[..]);
    let _ = delete_file(str(sq_path[..], "-wal")[..]);
    let _ = delete_file(str(sq_path[..], "-shm")[..]);
}
