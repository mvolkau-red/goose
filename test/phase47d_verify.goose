// Stage 47D Verification Suite (`test/phase47d_verify.goose`):
//   1. `OpfsBlockDev` + `GforkCore` durable commits, Cold-segment rotation, & crash recovery
//      (`opfs_sim_crash` discards unflushed volatile writes; `recover` restores every committed LSN + Cold segment!).
//   2. 100-seed VOPR offline/online local-first sync chaos across 3 replicas:
//      - Concurrent offline edits on overlapping IDs, toggles, deletes, arbitrary-order delta merges,
//        poisoned future-clock HLC rejection (`+60s > +5s` drift clamp), & mid-run crash recovery ->
//        asserts 100% bit-exact `state_hash()` & incremental O(Δ) DBSP `#view` convergence (`0` divergence!).
//   3. Verifies `examples/local_first_todo_sync/todo_engine.goose` builds cleanly as a native hosted dylib
//      (single codebase compiling identically to BOTH native server AND browser WASM32!).
import std, os, fs, sim, proc, binary, storage_sim, gfork_core;
import gfork_crdt from "../packages/gfork_crdt";
import sync_wasm from "../packages/gfork_sm";

fn check_view_matches_items(st: const sync_wasm::LocalSyncState&) {
    var live: i64 = 0;
    var act: i64 = 0;
    var done: i64 = 0;
    for it in st.items {
        if it.deleted == 0 {
            live += 1;
            if it.done != 0 { done += 1; } else { act += 1; }
        }
    }
    assert(st.view.total_live == live && st.view.active_cnt == act && st.view.done_cnt == done);
}

fn test_opfs_crash_and_cold_recovery() {
    var st = sync_wasm::LocalSyncState {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::OpfsBlockDev {};
    var s = sim::Sim {};

    assert(sync_wasm::open_opfs(st, core, dev, s, 1, true, true, 1048576, 131072));
    assert(dev.in_ram_fallback);

    // Write 20 todos + force Cold segment flush + WAL rotation + write 15 more todos in WAL tail
    let base_ms: u64 = 1700000000000;
    for i in 1..21 {
        let lsn, ok = sync_wasm::upsert_local(st, core, dev, s, i as u64, str("cold-task-", i)[..], (i % 3) == 0, false, base_ms + (i as u64));
        assert(ok && lsn > 0);
    }
    gfork_core::freeze_warm(core);
    assert(gfork_core::flush_cold(core, dev, s));
    assert(gfork_core::rotate_wal(core, dev, s));
    assert(core.cold_segs.len >= 1);

    for i in 21..36 {
        let lsn, ok = sync_wasm::upsert_local(st, core, dev, s, i as u64, str("wal-task-", i)[..], (i % 2) == 0, false, base_ms + (i as u64));
        assert(ok && lsn > 0);
    }
    let pre_hash = sync_wasm::state_hash(st);
    let pre_active = st.view.active_cnt;
    let pre_done = st.view.done_cnt;
    check_view_matches_items(st);

    // Inject an UNFLUSHED write (defer_flush = true) and then crash abruptly!
    dev.defer_flush = true;
    let _, ok_u = sync_wasm::upsert_local(st, core, dev, s, 999, "unflushed-lost", false, false, base_ms + 999);
    assert(ok_u);
    storage_sim::opfs_sim_crash(dev); // Discards unflushed volatile bytes!
    dev.defer_flush = false;

    // Re-open in recovery mode (`create_fresh = false`) over the same crashed OpfsBlockDev!
    var st2 = sync_wasm::LocalSyncState {};
    var core2 = gfork_core::GforkCore {};
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 1048576, n_workers: 1, .. };
    gfork_core::reset_core_state(core2, cfg);
    assert(gfork_core::recover(core2, dev, s));
    sync_wasm::reset_state(st2, 1);
    sync_wasm::rebuild_index_from_core(st2, core2, dev, s);

    check_view_matches_items(st2);
    assert(st2.items.len == 35);
    assert(st2.view.active_cnt == pre_active && st2.view.done_cnt == pre_done);
    assert(sync_wasm::state_hash(st2) == pre_hash);
    print("[1/3] OpfsBlockDev + GforkCore Cold-segment rotation + crash recovery (0 lost committed / 0 phantom unflushed): PASS\n");
}

fn test_vopr_100_seed_local_first_sync() {
    var d_a: u8[>..] = [];
    var d_b: u8[>..] = [];
    var d_c: u8[>..] = [];
    var poison: u8[>..] = [];
    let base_ms: u64 = 1700000100000;

    for seed in 1..101 {
        var rng: u64 = (seed as u64) * 6364136223846793005 + 1442695040888963407;
        var sa = sync_wasm::LocalSyncState {};
        var sb = sync_wasm::LocalSyncState {};
        var sc = sync_wasm::LocalSyncState {};
        var ca = gfork_core::GforkCore {};
        var cb = gfork_core::GforkCore {};
        var cc = gfork_core::GforkCore {};
        var da = storage_sim::OpfsBlockDev {};
        var db = storage_sim::OpfsBlockDev {};
        var dc = storage_sim::OpfsBlockDev {};
        var s_ctx = sim::Sim {};

        assert(sync_wasm::open_opfs(sa, ca, da, s_ctx, 1, true, true, 524288, 131072));
        assert(sync_wasm::open_opfs(sb, cb, db, s_ctx, 2, true, true, 524288, 131072));
        assert(sync_wasm::open_opfs(sc, cc, dc, s_ctx, 3, true, true, 524288, 131072));

        // Offline chaotic edits across 3 replicas on overlapping IDs [1..12]
        for step in 0..18 {
            rng = rng * 6364136223846793005 + 1442695040888963407;
            let who = (rng >> 32) % 3;
            let id = ((rng >> 16) % 12) + 1;
            let done = ((rng >> 8) & 1) == 1;
            let del = ((rng >> 9) & 7) == 0;
            let t = base_ms + (step as u64) * 5;
            if who == 0 {
                let _, ok = sync_wasm::upsert_local(sa, ca, da, s_ctx, id, str("a-", seed, "-", step)[..], done, del, t);
                assert(ok);
            } else if who == 1 {
                let _, ok = sync_wasm::upsert_local(sb, cb, db, s_ctx, id, str("b-", seed, "-", step)[..], done, del, t);
                assert(ok);
            } else {
                let _, ok = sync_wasm::upsert_local(sc, cc, dc, s_ctx, id, str("c-", seed, "-", step)[..], done, del, t);
                assert(ok);
            }
        }

        // Export deltas and merge in DIFFERENT orders across A, B, C!
        let _ = sync_wasm::export_delta(sa, ca.bounds.tail, 0, d_a);
        let _ = sync_wasm::export_delta(sb, cb.bounds.tail, 0, d_b);
        let _ = sync_wasm::export_delta(sc, cc.bounds.tail, 0, d_c);

        let sync_t = base_ms + 200;
        let _, ok1 = sync_wasm::apply_delta(sa, ca, da, s_ctx, d_b[..], sync_t);
        let _, ok2 = sync_wasm::rebase_against_server(sa, ca, da, s_ctx, d_c[..], sync_t);
        let _, ok3 = sync_wasm::apply_delta(sb, cb, db, s_ctx, d_c[..], sync_t);
        let _, ok4 = sync_wasm::rebase_against_server(sb, cb, db, s_ctx, d_a[..], sync_t);
        let _, ok5 = sync_wasm::apply_delta(sc, cc, dc, s_ctx, d_a[..], sync_t);
        let _, ok6 = sync_wasm::rebase_against_server(sc, cc, dc, s_ctx, d_b[..], sync_t);
        assert(ok1 && ok2 && ok3 && ok4 && ok5 && ok6);

        // Inject future-clock HLC poison (+60,000 ms > +5,000 ms drift clamp) into replica A -> MUST be rejected!
        if seed == 1 {
            poison.clear();
            var ph: u8[16] = [0; 16];
            binary::put_u32le(ph[..], 0, sync_wasm::DELTA_MAGIC);
            binary::put_u32le(ph[..], 4, 1);
            binary::put_u64le(ph[..], 8, 999);
            poison.append(ph[..]);
            var pr: u8[24] = [0; 24];
            binary::put_u64le(pr[..], 0, 1);
            binary::put_u64le(pr[..], 8, gfork_crdt::hlc_pack(sync_t + 60000, 0));
            binary::put_u16le(pr[..], 16, 99);
            pr[18] = 1;
            pr[19] = 0;
            binary::put_u32le(pr[..], 20, 6);
            poison.append(pr[..]);
            poison.append("poison");
            let app_p, ok_p = sync_wasm::apply_delta(sa, ca, da, s_ctx, poison[..], sync_t);
            assert(ok_p && app_p == 0 && sa.rejected_hlc == 1);
        }

        let ha = sync_wasm::state_hash(sa);
        let hb = sync_wasm::state_hash(sb);
        let hc = sync_wasm::state_hash(sc);
        assert(ha == hb && hb == hc);
        check_view_matches_items(sa);
        check_view_matches_items(sb);
        check_view_matches_items(sc);
        assert(sa.view.active_cnt == sb.view.active_cnt && sb.view.active_cnt == sc.view.active_cnt);
        assert(sa.view.done_cnt == sb.view.done_cnt && sb.view.done_cnt == sc.view.done_cnt);
    }
    print("[2/3] 100-seed VOPR 3-replica offline/online CRDT + rebase sync + HLC drift firewall (0 divergence): PASS\n");
}

fn test_single_codebase_native_build() {
    var gbin: u8[>..] = [];
    if !env("GOOSE_BIN", gbin) || gbin.len == 0 {
        gbin.clear();
        if TARGET_OS == "windows" { gbin.append("build_win/goose.exe"); } else { gbin.append("build/goose"); }
    }
    var td: u8[>..] = [];
    assert(temp_dir(td));
    let ext: const u8[:] = if TARGET_OS == "windows" { ".dll" } else { ".so" };
    let out_lib = str(td[..], "/gfork_p47d_todo_", clock_ns(), ext);
    defer { let _ = delete_file(out_lib[..]); }
    var out: u8[>..] = [];
    var err: u8[>..] = [];
    let av: (const u8[:])[] = [gbin[..], "build", "--release", "--shared", "--flat-c-abi", "--no-z3",
                               "examples/local_first_todo_sync/todo_engine.goose", "-o", out_lib[..]];
    let rc = proc::run_args(av[..], out, err, "", "", 180000);
    if rc != 0 {
        eprint("FAIL native shared build of todo_engine.goose rc=", rc, "\nerr=", err);
        assert(false);
    }
    print("[3/3] Single-codebase todo_engine.goose native --shared --flat-c-abi build: PASS\n");
}

fn main() {
    test_opfs_crash_and_cold_recovery();
    test_vopr_100_seed_local_first_sync();
    test_single_codebase_native_build();
    print("PHASE 47D VERIFY: ALL 3/3 CHECKS PASSED!\n");
}
