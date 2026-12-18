// Phase 39 Stage 39A Benchmark (`bench/gfork_ledger/bench_ledger.goose`):
// Measures 8,190-transfer batch throughput (`1.05 MiB` per batch) in 3 modes:
//   1. In-memory boot-allocated hot-table execution (8-in-flight prefetch + U128 + conservation)
//   2. Single-node durable `DirectIoRing` `O_DIRECT` + `fdatasync` WAL (multi-SQE pipelined 1.05 MiB write)
//   3. Single-node durable `DirectIoRing` + BLAKE3 MMR + Ed25519 checkpoint signing
//
// Build & Run:
//   goose build --release --cpu=native --lto=thin -o ledger_bench bench/gfork_ledger/bench_ledger.goose
//   ./ledger_bench
import std, os, fs, sim, storage_sim, gfork_core, merkle_log, tls_crypto, gfork_ledger;

fn mk_acct(id: u64) -> gfork_ledger::Account {
    return gfork_ledger::Account { id: u128_from(id), ledger: 1, code: 1, .. };
}

fn mk_xfr(id: u64, deb: u64, crd: u64, amt: u64) -> gfork_ledger::Transfer {
    return gfork_ledger::Transfer {
        id: u128_from(id), debit_account_id: u128_from(deb),
        credit_account_id: u128_from(crd), amount: u128_from(amt),
        ledger: 1, code: 1, ..
    };
}

fn main() {
    let n_accounts: i64 = 10000;
    let n_batches:  i64 = 16; // 16 x 8,190 = 131,040 transfers per run
    let batch_sz = gfork_ledger::MAX_LEDGER_BATCH;
    let total_xfrs = n_batches * batch_sz;

    var accts: gfork_ledger::Account[>..] = [];
    for i in 1..n_accounts + 1 { accts.push(mk_acct(i as u64)); }

    // Pre-build 16 batches of 8,190 unique transfers
    var all_xfrs: gfork_ledger::Transfer[>..] = [];
    for b in 0..n_batches {
        for i in 0..batch_sz {
            let tid = (b * batch_sz + i + 1) as u64;
            let deb = (((i * 131 + b * 17) % n_accounts) + 1) as u64;
            var crd = (((i * 257 + b * 31 + 7) % n_accounts) + 1) as u64;
            if crd == deb { crd = if deb == (n_accounts as u64) { 1 } else { deb + 1 }; }
            all_xfrs.push(mk_xfr(tid, deb, crd, 100));
        }
    }

    var errs: gfork_ledger::BatchResult[>..] = [];

    // 1. In-memory boot-allocated hot-table throughput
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
    let tps_mem = (total_xfrs as f64) * 1e9 / dt_mem_ns;
    print("GforkLedger [in-memory 8190-batch]: ", total_xfrs, " xfrs in ",
          (dt_mem_ns as f64) / 1e6, " ms -> ", tps_mem / 1e6, " M TPS (U256 conservation EXACT)");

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
        wal_zone_bytes:          33554432, // 32 MiB WAL zone
        disk_cap_bytes:          67108864, // 64 MiB image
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
    print("GforkLedger [DirectIoRing O_DIRECT + fdatasync 8190-batch]: ", total_xfrs, " xfrs in ",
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
    print("GforkLedger [DirectIoRing + BLAKE3 MMR + Ed25519 8190-batch]: ", total_xfrs, " xfrs in ",
          (dt_mmr_ns as f64) / 1e6, " ms -> ", tps_mmr / 1e6, " M TPS");
    let _ = delete_file(wal_path1[..]);
    let _ = delete_file(wal_path2[..]);
}
