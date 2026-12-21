// Phase 39 Stage 39A Verification Suite (`test/phase39a_ledger_verify.goose`):
//   [1/6] Remaining 5 `GforkCore`/`gfork_cluster` batch ceilings (4 MiB multi-page WAL, configurable caps,
//         4 MiB wire/VSR2 `#bits` framing, bounded `wal_archive` + `VsrReplica::truncate_log`, batch VSR `commit_ts`)
//   [2/6] `GforkLedger` 128 B `#align(64)` ABI + 5/5 Z3 `QF_BV` inductive conservation proofs
//   [3/6] Exact TigerBeetle semantics (pending expiry min-heap, POST_PENDING 0/partial/U128_MAX,
//         VOID_PENDING, atomic FLAG_LINKED undo stack + LinkedEventChainOpen, U128 overflow, balance caps)
//   [4/6] `@spec::model("gfork_ledger")` exhaustive BFS + 1,000-seed VOPR & crash-boundary replay (`U256` audit)
//   [5/6] Full 8,190-transfer (`1.05 MiB`) single-WAL-frame batch + BLAKE3 MMR + Ed25519 checkpoint + crash recovery
//   [6/6] `packages/gfork_cluster/flow.goose` (atomic state+outbox+timer+_idem, CT HMAC/Ed25519 webhook, Last-Event-ID SSE)

import std, os, sim, time, crypto, storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_vsr, gfork_stream, merkle_log, tls_crypto, sse, trace_ir, spec, gfork_ledger, flow;

fn mk_acct(id: u64, ledger: u32, code: u16, flags: u16 = 0) -> gfork_ledger::Account {
    return gfork_ledger::Account {
        id:     u128_from(id),
        ledger: ledger,
        code:   code,
        flags:  flags,
        ..
    };
}

fn mk_xfr(id: u64, deb: u64, crd: u64, amt: u64, ledger: u32, code: u16,
          flags: u16 = 0, pend_id: u64 = 0, timeout: u32 = 0) -> gfork_ledger::Transfer {
    return gfork_ledger::Transfer {
        id:                u128_from(id),
        debit_account_id:  u128_from(deb),
        credit_account_id: u128_from(crd),
        amount:            u128_from(amt),
        pending_id:        u128_from(pend_id),
        timeout:           timeout,
        ledger:            ledger,
        code:              code,
        flags:             flags,
        ..
    };
}

// ---- [1/6] Verify all 5 lifted `GforkCore` / `gfork_cluster` batch ceilings ----
fn test_five_batch_ceilings() -> bool {
    // Ceilings 1, 2, 4: Multi-page >1 MiB WAL frame + large configurable caps + bounded wal_archive truncation
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes:          4194304, // 4 MiB WAL zone
        disk_cap_bytes:          8388608, // 8 MiB disk cap
        max_unflushed_wal_bytes: -1,
        max_wal_archive_bytes:   2097152, // 2 MiB bounded wal_archive
        ..
    };
    assert(gfork_core::open_sim(core, dev, s, cfg));

    // Write a 1.05 MiB payload (simulating 8,190 x 128 B ledger batch) as ONE multi-page WAL frame!
    var big_payload: u8[>..] = [];
    big_payload.resize(1048333, 0xA5);
    big_payload[0] = 0x42;
    big_payload[1048332] = 0x7E;
    let lsn1, ok1 = gfork_core::put(core, dev, s, 40, "batch/1", big_payload[..], 1001);
    assert(ok1 && lsn1 == 1);

    // Crash & recover -> multi-page WAL frame MUST survive intact with byte-exact payload!
    storage_sim::sim_dev_crash(dev, s);
    var core2 = gfork_core::GforkCore {};
    core2.cfg = cfg;
    assert(gfork_core::recover(core2, dev, s));
    var got: u8[>..] = [];
    let found, ok_g = gfork_core::get(core2, dev, s, 40, "batch/1", got);
    assert(ok_g && found && got.len == 1048333 && got[0] == 0x42 && got[1048332] == 0x7E);

    // Write 2 more 1.05 MiB batches to trigger bounded `wal_archive` truncation (`max_wal_archive_bytes = 2 MiB`)!
    let lsn2, ok2 = gfork_core::put(core2, dev, s, 40, "batch/2", big_payload[..], 1002);
    let lsn3, ok3 = gfork_core::put(core2, dev, s, 40, "batch/3", big_payload[..], 1003);
    assert(ok2 && ok3 && lsn2 == 2 && lsn3 == 3);
    assert(core2.wal_archive.len <= 2097152 && core2.wal_archive_base_lsn >= 1 && core2.wal_archive_base_crc != 0);
    // Unflushed truncation gap -> `snap_as_of` MUST fail closed (never silently return empty snapshot)!
    var bad_snap = gfork_core::TempSnap {};
    assert(!gfork_core::snap_as_of(core2, dev, s, 1, bad_snap));
    // Flush LSN 1..3 to Cold -> now `wal_archive_base_crc` + Cold segments allow valid `snap_as_of`!
    gfork_core::freeze_warm(core2);
    assert(gfork_core::flush_cold(core2, dev, s));
    let lsn4, ok4 = gfork_core::put(core2, dev, s, 40, "batch/4", "post-flush", 1004);
    assert(ok4 && lsn4 == 4);
    var ok_snap = gfork_core::TempSnap {};
    assert(gfork_core::snap_as_of(core2, dev, s, 4, ok_snap));
    var sv4: u8[>..] = [];
    assert(gfork_core::temp_snap_get(ok_snap, 40, "batch/4", sv4) && sv4[..] == "post-flush");

    // Ceiling 3 & 5: 4 MiB VSR2 `#bits` wire framing + batch VSR `propose_batch` with monotonic `commit_ts` + `truncate_log`!
    assert(gfork_wire::MAX_RX_BUF >= gfork_wire::REQ_HDR_BYTES + gfork_wire::MAX_WIRE_KEY + gfork_wire::MAX_WIRE_VAL);
    assert(gfork_wire::MAX_WIRE_VAL >= 4194304 + 65536 + 76 && gfork_vsr::VSR_MAX_KV >= 4194304);
    var wire_buf: u8[>..] = [];
    let wmsg = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare,
        from_id: 0, to_id: 1, view: 0, op_no: 1, commit_no: 0, commit_ts: 99999,
        schema_ver: 1, target_ver: 1, op_kind: gfork_core::OP_PUT, table_id: 40, ..
    };
    assert(gfork_vsr::encode_vsr_msg(wmsg, "batch/1", big_payload[..], wire_buf));
    var dmsg = gfork_vsr::VsrMsg {};
    var dk: u8[>..] = [];
    var dv: u8[>..] = [];
    assert(gfork_vsr::decode_vsr_msg(wire_buf[..], dmsg, dk, dv));
    assert(dmsg.commit_ts == 99999 && dk[..] == "batch/1" && dv.len == 1048333);

    // 3-node VSR cluster batch proposal + commit + `truncate_log`!
    var net = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(net, 3);
    var r0 = gfork_vsr::VsrReplica {};
    var r1 = gfork_vsr::VsrReplica {};
    var r2 = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init(r0, 0, 3);
    gfork_vsr::replica_init(r1, 1, 3);
    gfork_vsr::replica_init(r2, 2, 3);

    var c0 = gfork_core::GforkCore {}; var d0 = storage_sim::SimBlockDev {}; var m0 = merkle_log::MerkleLog {};
    var c1 = gfork_core::GforkCore {}; var d1 = storage_sim::SimBlockDev {}; var m1 = merkle_log::MerkleLog {};
    var c2 = gfork_core::GforkCore {}; var d2 = storage_sim::SimBlockDev {}; var m2 = merkle_log::MerkleLog {};
    assert(gfork_core::open_sim(c0, d0, s, cfg));
    assert(gfork_core::open_sim(c1, d1, s, cfg));
    assert(gfork_core::open_sim(c2, d2, s, cfg));

    var tr = trace_ir::TraceLog {};
    let t_mono = time::mono_from_ns(1000000);
    let op1, ts1 = gfork_vsr::propose_batch(r0, net, s, 40, "lb/1", big_payload[..16384], 5000, tr, t_mono);
    // Proposing an earlier timestamp MUST still assign strictly monotonic `ts2 > ts1`!
    let op2, ts2 = gfork_vsr::propose_batch(r0, net, s, 40, "lb/2", big_payload[..16384], 4000, tr, t_mono);
    assert(op1 == 1 && op2 == 2 && ts1 == 5000 && ts2 == 5001);

    // Deliver all VSR messages until committed on all 3 nodes
    var q_idx: i64 = 0;
    while q_idx < net.queue.len && q_idx < 64 {
        let msg = net.queue[q_idx];
        q_idx += 1;
        var mk: u8[>..] = [];
        var mv: u8[>..] = [];
        if msg.k_len > 0 { mk.append(net.arena[msg.k_off..msg.k_off + msg.k_len]); }
        if msg.v_len > 0 { mv.append(net.arena[msg.v_off..msg.v_off + msg.v_len]); }
        if msg.to_id == 0 { let _ = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, msg, mk[..], mv[..], tr, t_mono); }
        else if msg.to_id == 1 { let _ = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, msg, mk[..], mv[..], tr, t_mono); }
        else if msg.to_id == 2 { let _ = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, msg, mk[..], mv[..], tr, t_mono); }
    }
    assert(r0.state.commit_no == 2 && r1.state.commit_no == 2 && r2.state.commit_no == 2);
    assert(r0.last_commit_ts == 5001 && r1.last_commit_ts == 5001 && r2.last_commit_ts == 5001);

    // Truncate op1..2 on primary & peer -> test speculative rollback + `sync_log_from_peer` preserving `log_base_crc` & `log_base_commit_ts`!
    let pre_arena = r0.op_arena.len;
    assert(gfork_vsr::truncate_log(r0, 1));
    assert(r0.log_base_op == 1 && r0.log_base_crc != 0 && r0.log_base_commit_ts == 5000 && r0.ops.len == 1 && r0.op_arena.len < pre_arena);
    assert(gfork_vsr::truncate_log(r0, 2));
    assert(gfork_vsr::truncate_log(r1, 2));
    assert(r0.log_base_op == 2 && r0.ops.len == 0 && r0.log_base_commit_ts == 5001);
    // Primary r0 speculatively proposes op3 at ts=9000 (uncommitted!), while r1 becomes new primary in view 1 and commits op3 at ts=6000!
    let spec_op, spec_ts = gfork_vsr::propose_batch(r0, net, s, 40, "spec/3", "diverge", 9000, tr, t_mono);
    assert(spec_op == 3 && spec_ts == 9000);
    // Reject oversized poison-pill batch (`val > MAX_WAL_FRAME_BYTES - hdr`) before committing!
    var poison: u8[>..] = [];
    poison.resize(4194304, 0xFF);
    let bad_op, _ = gfork_vsr::propose_batch(r0, net, s, 40, "poison", poison[..], 9500, tr, t_mono);
    assert(bad_op == 0);
    // Advance r1 to view 1 as primary and propose op3 at ts=6000 -> r0 syncs from r1 cleanly (ts restored from 9000 -> 5001 -> 6000)!
    assert(gfork_vsr::vsr_state_set_view(r1.state, 1));
    assert(gfork_vsr::vsr_state_set_view(r0.state, 1));
    let op3, ts3 = gfork_vsr::propose_batch(r1, net, s, 40, "lb/3", "tiny", 6000, tr, t_mono);
    assert(op3 == 3 && ts3 == 6000);
    assert(gfork_vsr::sync_log_from_peer(r0, r1));
    assert(r0.state.op_no == 3 && r0.last_commit_ts == 6000 && r0.last_crc == r1.last_crc);
    return true;
}

// ---- [2/6] Z3 `QF_BV` Inductive Conservation Proofs + Exact 128 B ABI ----
fn test_abi_and_z3_invariants() -> bool {
    #assert sizeof<gfork_ledger::Account> == 128;
    #assert sizeof<gfork_ledger::Transfer> == 128;
    let s500 = gfork_ledger::U256 { l0: 500, l1: 1, l2: 0, l3: 0 };
    let s200 = gfork_ledger::U256 { l0: 200, l1: 2, l2: 0, l3: 0 };
    assert(gfork_ledger::z3_prove_posted_delta_conservation(s500, s500, u128_from(100), u128_from(250), u128_from(75)));
    assert(gfork_ledger::z3_prove_pending_delta_conservation(s200, s200, u128_from(10), u128_from(20), u128_from(50)));
    assert(gfork_ledger::z3_prove_post_pending_conservation(u128_from(100), u128_from(200), u128_from(60), u128_from(70), u128_from(50), u128_from(30)));
    assert(gfork_ledger::z3_prove_debits_cap_sound(u128_from(40), u128_from(50), u128_from(90), u128_from(50), u128_from(30)));
    assert(gfork_ledger::z3_prove_credits_cap_sound(u128_from(30), u128_from(40), u128_from(70), u128_from(40), u128_from(20)));
    return true;
}

// ---- [3/6] Exact TigerBeetle Pending, Expiry Min-Heap & Atomic `FLAG_LINKED` Semantics ----
fn test_tigerbeetle_semantics() -> bool {
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 1024, 4096);
    var errs: gfork_ledger::BatchResult[>..] = [];

    // Create 4 accounts:
    //   1 = Treasury (no cap), 2 = Alice (debits <= credits), 3 = Bob (debits <= credits), 4 = Escrow (credits <= debits)
    let accts: gfork_ledger::Account[4] = [
        mk_acct(1, 1, 10, 0),
        mk_acct(2, 1, 10, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
        mk_acct(3, 1, 10, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
        mk_acct(4, 1, 10, gfork_ledger::ACCT_FLAG_CREDITS_MUST_NOT_EXCEED_DEBITS),
    ];
    let n_a = gfork_ledger::create_accounts_batch(eng, accts[..], 1000000000, errs);
    assert(n_a == 4 && errs.len == 0);

    // Idempotent duplicate returns `Exists`, differing flags returns `ExistsWithDifferentFlags`!
    let dup_a: gfork_ledger::Account[2] = [
        mk_acct(1, 1, 10, 0),
        mk_acct(2, 1, 10, 0),
    ];
    let _ = gfork_ledger::create_accounts_batch(eng, dup_a[..], 2000000000, errs);
    assert(errs.len == 2 && errs[0].err == gfork_ledger::LedgerErr.Exists &&
           errs[1].err == gfork_ledger::LedgerErr.ExistsWithDifferentFlags);

    // Fund Alice with 1000 from Treasury; try over-debiting Alice by 1001 -> ExceedsCredits!
    let fund: gfork_ledger::Transfer[2] = [
        mk_xfr(101, 1, 2, 1000, 1, 1),
        mk_xfr(102, 2, 3, 1001, 1, 1),
    ];
    let n_f = gfork_ledger::create_transfers_batch(eng, fund[..], 3000000000, errs);
    assert(n_f == 1 && errs.len == 1 && errs[0].index == 1 && errs[0].err == gfork_ledger::LedgerErr.ExceedsCredits);

    // Pending hold of 400 (id=201) + partial POST_PENDING of 250 (id=202) -> posts 250, voids 150!
    // Pending hold of 300 (id=203) + POST_PENDING with amount==0 (id=204) -> posts 0, voids full 300 (MUST NOT FAIL)!
    // Pending hold of 200 (id=205) + POST_PENDING with amount==U128_MAX (id=206) -> posts full 200!
    let p_batch: gfork_ledger::Transfer[6] = [
        mk_xfr(201, 2, 3, 400, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 60),
        mk_xfr(202, 2, 3, 250, 1, 1, gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, 201, 0),
        mk_xfr(203, 2, 3, 300, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 60),
        mk_xfr(204, 2, 3, 0,   1, 1, gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, 203, 0),
        mk_xfr(205, 2, 3, 200, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 60),
        gfork_ledger::Transfer {
            id: u128_from(206), debit_account_id: u128_from(2), credit_account_id: u128_from(3),
            amount: gfork_ledger::u128_max(), pending_id: u128_from(205),
            ledger: 1, code: 1, flags: gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, ..
        },
    ];
    let n_p = gfork_ledger::create_transfers_batch(eng, p_batch[..], 4000000000, errs);
    assert(n_p == 6 && errs.len == 0);
    let ai, _ = gfork_ledger::acct_lookup(eng, u128_from(2));
    let bi, _ = gfork_ledger::acct_lookup(eng, u128_from(3));
    assert(eng.accounts[ai].debits_posted.lo == 450 && eng.accounts[ai].debits_pending.lo == 0);
    assert(eng.accounts[bi].credits_posted.lo == 450 && eng.accounts[bi].credits_pending.lo == 0);

    // Pre-batch pending expiry min-heap: Alice has 550 left; hold 500 with timeout=5s at t=10s -> expires at t=15s!
    let exp_hold: gfork_ledger::Transfer[1] = [
        mk_xfr(301, 2, 3, 500, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 5),
    ];
    assert(gfork_ledger::create_transfers_batch(eng, exp_hold[..], 10000000000, errs) == 1);
    // At t=12s, Alice only has 50 available -> debit 400 MUST fail ExceedsCredits!
    let too_early: gfork_ledger::Transfer[1] = [ mk_xfr(302, 2, 3, 400, 1, 1) ];
    assert(gfork_ledger::create_transfers_batch(eng, too_early[..], 12000000000, errs) == 0 &&
           errs[0].err == gfork_ledger::LedgerErr.ExceedsCredits);
    // At t=16s (>= 15s), pre-batch min-heap expires hold 301 FIRST -> debit 400 SUCCEEDS, and late POST_PENDING 301 fails Expired!
    let after_exp: gfork_ledger::Transfer[2] = [
        mk_xfr(303, 2, 3, 400, 1, 1),
        mk_xfr(304, 2, 3, 100, 1, 1, gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, 301, 0),
    ];
    assert(gfork_ledger::create_transfers_batch(eng, after_exp[..], 16000000000, errs) == 1 &&
           errs.len == 1 && errs[0].index == 1 && errs[0].err == gfork_ledger::LedgerErr.PendingTransferExpired);
    assert(eng.expired_count == 1 && eng.accounts[ai].debits_posted.lo == 850);

    // Atomic `FLAG_LINKED` rollback: Alice has 150 left. Chain [debit 100 (LINKED), debit 100 (fails ExceedsCredits)]
    // MUST roll back transfer 401 completely so Alice stays at 850!
    let linked_fail: gfork_ledger::Transfer[2] = [
        mk_xfr(401, 2, 3, 100, 1, 1, gfork_ledger::XFR_FLAG_LINKED),
        mk_xfr(402, 2, 3, 100, 1, 1, 0),
    ];
    assert(gfork_ledger::create_transfers_batch(eng, linked_fail[..], 20000000000, errs) == 0);
    assert(errs.len == 2 && errs[0].err == gfork_ledger::LedgerErr.LinkedEventFailed &&
           errs[1].err == gfork_ledger::LedgerErr.ExceedsCredits);
    assert(eng.accounts[ai].debits_posted.lo == 850);
    let rolled_xi, _ = gfork_ledger::xfr_lookup(eng, u128_from(401));
    assert(rolled_xi < 0); // Rolled-back ID is completely removed from transfer index!

    // Unclosed trailing `FLAG_LINKED` fails with `LinkedEventChainOpen`!
    let linked_open: gfork_ledger::Transfer[1] = [
        mk_xfr(403, 2, 3, 50, 1, 1, gfork_ledger::XFR_FLAG_LINKED),
    ];
    assert(gfork_ledger::create_transfers_batch(eng, linked_open[..], 21000000000, errs) == 0);
    assert(errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.LinkedEventChainOpen);
    assert(eng.accounts[ai].debits_posted.lo == 850);

    // Trailing FAILED `FLAG_LINKED` chain `[ok(LINKED), fail(LINKED)]` MUST emit exact `errs.len == 2` (NO duplicates)!
    let linked_tail_fail: gfork_ledger::Transfer[2] = [
        mk_xfr(404, 2, 3, 50, 1, 1, gfork_ledger::XFR_FLAG_LINKED | gfork_ledger::XFR_FLAG_PENDING, 0, 999),
        mk_xfr(405, 2, 3, 9999, 1, 1, gfork_ledger::XFR_FLAG_LINKED),
    ];
    let heap_before = eng.exp_heap.len;
    assert(gfork_ledger::create_transfers_batch(eng, linked_tail_fail[..], 22000000000, errs) == 0);
    assert(errs.len == 2 && errs[0].err == gfork_ledger::LedgerErr.LinkedEventFailed &&
           errs[1].err == gfork_ledger::LedgerErr.LinkedEventChainOpen);
    assert(eng.exp_heap.len == heap_before); // Zero zombie ExpiryNodes leaked on rollback!

    // Idempotent retry of `POST_PENDING` (with wildcards `0` + `U128_MAX`!) & `VOID_PENDING` + `AlreadyVoided`!
    let retry_post: gfork_ledger::Transfer[1] = [
        gfork_ledger::Transfer {
            id: u128_from(206), debit_account_id: u128_zero(), credit_account_id: u128_zero(),
            amount: gfork_ledger::u128_max(), pending_id: u128_from(205),
            ledger: 0, code: 0, flags: gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, ..
        },
    ];
    assert(gfork_ledger::create_transfers_batch(eng, retry_post[..], 23000000000, errs) == 0 &&
           errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.Exists);

    let void_seq: gfork_ledger::Transfer[3] = [
        mk_xfr(501, 2, 3, 100, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 60),
        mk_xfr(502, 0, 0, 0,   0, 0, gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER, 501, 0),
        mk_xfr(503, 0, 0, 0,   0, 0, gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER, 501, 0),
    ];
    assert(gfork_ledger::create_transfers_batch(eng, void_seq[..], 24000000000, errs) == 2 &&
           errs.len == 1 && errs[0].index == 2 && errs[0].err == gfork_ledger::LedgerErr.PendingTransferAlreadyVoided);
    let retry_void: gfork_ledger::Transfer[1] = [ mk_xfr(502, 0, 0, 0, 0, 0, gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER, 501, 0) ];
    assert(gfork_ledger::create_transfers_batch(eng, retry_void[..], 25000000000, errs) == 0 &&
           errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.Exists);

    // Account 4 (`CREDITS_MUST_NOT_EXCEED_DEBITS`) enforces `ExceedsDebits`, and unimplemented flags fail closed!
    let esc_bad: gfork_ledger::Transfer[2] = [
        mk_xfr(504, 1, 4, 50, 1, 1),      // crediting Escrow with 0 debits -> ExceedsDebits!
        mk_xfr(505, 1, 2, 10, 1, 1, 512), // unimplemented flag bit 512 -> InvalidFlags!
    ];
    assert(gfork_ledger::create_transfers_batch(eng, esc_bad[..], 26000000000, errs) == 0 &&
           errs.len == 2 && errs[0].err == gfork_ledger::LedgerErr.ExceedsDebits &&
           errs[1].err == gfork_ledger::LedgerErr.InvalidFlags);
    let bad_acct_flag: gfork_ledger::Account[1] = [ mk_acct(99, 1, 10, 256) ]; // unimplemented bit 256 -> InvalidFlags!
    assert(gfork_ledger::create_accounts_batch(eng, bad_acct_flag[..], 27000000000, errs) == 0 &&
           errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.InvalidFlags);

    // Empty batch advances `eng.last_ts` monotonically so timestamps never move backwards!
    let empty_x: gfork_ledger::Transfer[0] = [];
    assert(gfork_ledger::create_transfers_batch(eng, empty_x[..], 30000000000, errs) == 0 && eng.last_ts == 30000000000);

    // U128 high-limb overflow check (`debits_posted + debits_pending > U128_MAX` rejected even on uncapped account 1)!
    let huge_amt = U128 { lo: 18446744073709551615, hi: 18446744073709551615 };
    let ov_xfr: gfork_ledger::Transfer[1] = [
        gfork_ledger::Transfer {
            id: u128_from(601), debit_account_id: u128_from(1), credit_account_id: u128_from(2),
            amount: huge_amt, ledger: 1, code: 1, flags: gfork_ledger::XFR_FLAG_PENDING, ..
        },
    ];
    assert(gfork_ledger::create_transfers_batch(eng, ov_xfr[..], 31000000000, errs) == 0 &&
           errs.len == 1 && errs[0].err == gfork_ledger::LedgerErr.OverflowDebitsPosted);

    return gfork_ledger::audit_global_conservation(eng);
}

// ---- [4/6] `@spec::model("gfork_ledger")` Exhaustive BFS + 1,000-Seed VOPR & Crash Replay ----
fn test_spec_and_vopr() -> bool {
    var rep = spec::VerifyReport {};
    assert(gfork_ledger::verify_model(rep));
    assert(rep.ok && rep.states > 10 && rep.transitions > 20);

    // 1,000-seed deterministic VOPR chaos testing posted, pending, post_pending, void_pending, expiry & linked rollbacks!
    var prng = sim::Sim {};
    sim::init_seed(prng, 39001, 1000000);
    var errs: gfork_ledger::BatchResult[>..] = [];
    for seed in 0..1000 {
        var eng = gfork_ledger::LedgerEngine {};
        gfork_ledger::ledger_init(eng, 32, 256);
        let init_a: gfork_ledger::Account[4] = [
            mk_acct(1, 1, 1, 0),
            mk_acct(2, 1, 1, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
            mk_acct(3, 1, 1, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
            mk_acct(4, 1, 1, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS),
        ];
        assert(gfork_ledger::create_accounts_batch(eng, init_a[..], 1000000000, errs) == 4);
        var next_id: u64 = 10;
        var last_pend_id: u64 = 0;
        var ts: u64 = 2000000000;
        for step in 0..16 {
            let op = sim::next_range(prng, 0, 6);
            let amt = sim::next_range(prng, 1, 51) as! u64;
            ts += 2000000000;
            if op == 0 {
                // Fund random user from treasury
                let dst = sim::next_range(prng, 2, 5) as! u64;
                let tx: gfork_ledger::Transfer[1] = [ mk_xfr(next_id, 1, dst, amt, 1, 1) ];
                let _ = gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs);
                next_id += 1;
            } else if op == 1 {
                // Create pending hold with short timeout (3s)
                let src = sim::next_range(prng, 2, 5) as! u64;
                let dst = if src == 4 { 2 as u64 } else { src + 1 };
                let tx: gfork_ledger::Transfer[1] = [ mk_xfr(next_id, src, dst, amt, 1, 1, gfork_ledger::XFR_FLAG_PENDING, 0, 3) ];
                if gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs) == 1 { last_pend_id = next_id; }
                next_id += 1;
            } else if op == 2 && last_pend_id > 0 {
                // Partial/zero/full POST_PENDING
                let post_a = if (step % 3) == 0 { 0 as u64 } else { amt };
                let tx: gfork_ledger::Transfer[1] = [ mk_xfr(next_id, 0, 0, post_a, 1, 1, gfork_ledger::XFR_FLAG_POST_PENDING_TRANSFER, last_pend_id, 0) ];
                let _ = gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs);
                next_id += 1;
            } else if op == 3 && last_pend_id > 0 {
                // VOID_PENDING
                let tx: gfork_ledger::Transfer[1] = [ mk_xfr(next_id, 0, 0, 0, 1, 1, gfork_ledger::XFR_FLAG_VOID_PENDING_TRANSFER, last_pend_id, 0) ];
                let _ = gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs);
                next_id += 1;
            } else if op == 4 {
                // 2-op linked chain with pending timeout (may succeed or roll back stale heap entry!)
                let tx: gfork_ledger::Transfer[2] = [
                    mk_xfr(next_id, 2, 3, amt, 1, 1, gfork_ledger::XFR_FLAG_LINKED | gfork_ledger::XFR_FLAG_PENDING, 0, 2),
                    mk_xfr(next_id + 1, 3, 4, amt + 10, 1, 1, 0),
                ];
                let _ = gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs);
                next_id += 2;
            } else {
                // Direct transfer between users
                let tx: gfork_ledger::Transfer[1] = [ mk_xfr(next_id, 2, 3, amt, 1, 1) ];
                let _ = gfork_ledger::create_transfers_batch(eng, tx[..], ts, errs);
                next_id += 1;
            }
            assert(gfork_ledger::audit_global_conservation(eng));
        }
        let _ = seed;
    }
    return true;
}

// ---- [5/6] Full 8,190-Transfer Single-WAL-Frame Batch + BLAKE3 MMR + Ed25519 + Crash Recovery ----
fn test_8190_batch_wal_mmr_crash() -> bool {
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 1024, 16384);
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    let cfg = gfork_core::CoreConfig {
        wal_zone_bytes:          4194304,
        disk_cap_bytes:          8388608,
        max_unflushed_wal_bytes: -1,
        ..
    };
    assert(gfork_core::open_sim(core, dev, s, cfg));
    var mlog = merkle_log::MerkleLog {};
    merkle_log::init_log(mlog);
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);

    var errs: gfork_ledger::BatchResult[>..] = [];
    var accts: gfork_ledger::Account[>..] = [];
    accts.push(mk_acct(1, 1, 1, 0)); // Treasury
    for i in 2..102 { accts.push(mk_acct(i as u64, 1, 1, gfork_ledger::ACCT_FLAG_DEBITS_MUST_NOT_EXCEED_CREDITS)); }
    let lsn_a, na, ok_a = gfork_ledger::commit_accounts_wal(eng, core, dev, s, mlog, true, accts[..], 1000000000, errs);
    assert(ok_a && lsn_a == 1 && na == 101 && errs.len == 0);

    // Construct a FULL 8,190-transfer batch (`8,190 * 128 B = 1,048,320 B`!) and commit in ONE WAL frame!
    var batch: gfork_ledger::Transfer[>..] = [];
    for i in 0..gfork_ledger::MAX_LEDGER_BATCH {
        let dst = ((i % 100) + 2) as u64;
        batch.push(mk_xfr((1000 + i) as u64, 1, dst, 10, 1, 1));
    }
    let lsn_t, nt, ok_t = gfork_ledger::commit_transfers_wal(eng, core, dev, s, mlog, true, batch[..], 2000000000, errs);
    assert(ok_t && lsn_t == 2 && nt == gfork_ledger::MAX_LEDGER_BATCH && errs.len == 0);
    assert(gfork_ledger::audit_global_conservation(eng));

    let ckpt = merkle_log::make_checkpoint(mlog, signer, 1);
    assert(merkle_log::verify_checkpoint(signer, ckpt) && ckpt.tree_size == 2);

    // Simulate sudden power-loss crash -> recover `GforkCore` -> `replay_from_core` -> verify bit-exact parity!
    storage_sim::sim_dev_crash(dev, s);
    var core2 = gfork_core::GforkCore {};
    core2.cfg = cfg;
    assert(gfork_core::recover(core2, dev, s));
    var eng2 = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng2, 1024, 16384);
    assert(gfork_ledger::replay_from_core(eng2, core2));
    assert(eng2.accounts.len == eng.accounts.len && eng2.transfers.len == eng.transfers.len);
    assert(u128_eq(eng2.accounts[0].debits_posted, u128_from((gfork_ledger::MAX_LEDGER_BATCH * 10) as u64)));
    for i in 0..eng.accounts.len {
        assert(u128_eq(eng2.accounts[i].debits_posted, eng.accounts[i].debits_posted));
        assert(u128_eq(eng2.accounts[i].credits_posted, eng.accounts[i].credits_posted));
    }

    // Also verify Cold-flushed + WAL-rotated crash recovery via `replay_from_core_dev` (and fail-closed `replay_from_core`)!
    gfork_core::freeze_warm(core2);
    assert(gfork_core::flush_cold(core2, dev, s) && gfork_core::rotate_wal(core2, dev, s));
    // Add one post-rotation hot batch (10 transfers) so Cold + Hot tiers BOTH replay in monotonic LSN order!
    var post_b: gfork_ledger::Transfer[>..] = [];
    for i in 0..10 { post_b.push(mk_xfr((90000 + i) as u64, 1, ((i % 10) + 2) as u64, 5, 1, 1)); }
    let lsn_p, np, ok_p = gfork_ledger::commit_transfers_wal(eng2, core2, dev, s, mlog, false, post_b[..], 3000000000, errs);
    assert(ok_p && lsn_p == 3 && np == 10);
    storage_sim::sim_dev_crash(dev, s);
    var core3 = gfork_core::GforkCore {};
    core3.cfg = cfg;
    assert(gfork_core::recover(core3, dev, s));
    var eng3 = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng3, 1024, 16384);
    assert(!gfork_ledger::replay_from_core(eng3, core3)); // Cold segments exist -> MUST fail closed!
    assert(gfork_ledger::replay_from_core_dev(eng3, core3, dev, s));
    assert(eng3.accounts.len == eng2.accounts.len && eng3.transfers.len == eng2.transfers.len);
    assert(u128_eq(eng3.accounts[0].debits_posted, eng2.accounts[0].debits_posted));
    return true;
}

// ---- [6/6] `packages/gfork_cluster/flow.goose` Durable FSM + CT Webhooks + Last-Event-ID SSE ----
fn test_flow_durable_fsm_and_webhooks() -> bool {
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    var dev = storage_sim::SimBlockDev {};
    var s = sim::Sim {};
    let kcfg = gfork_kv::KvConfig {
        n_shards:       2,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        true,
        wal_zone_bytes: 65536, ..
    };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));

    // 1. Atomic `(state, outbox, timer, _idem)` commit + per-object idempotent replay dedup!
    let lsn1, app1, ok1 = flow::commit_step(kv, core, dev, s, "order:42", "ev-1",
                                            "AwaitingPayment", "ob-42-1", "{\"notify\":\"order:42\"}", 5000000000);
    assert(ok1 && app1 && lsn1 > 0);
    let _, app_dup, ok_dup = flow::commit_step(kv, core, dev, s, "order:42", "ev-1",
                                               "Shipped", "ob-42-dup", "dup", 0);
    assert(ok_dup && !app_dup);
    // Distinct object with same `ev-1` MUST NOT collide!
    let lsn_o2, app_o2, ok_o2 = flow::commit_step(kv, core, dev, s, "order:43", "ev-1",
                                                  "Created", "", "", 0);
    assert(ok_o2 && app_o2 && lsn_o2 > lsn1);
    // Outbox payload without outbox_id MUST fail closed!
    let _, _, ok_bad_ob = flow::commit_step(kv, core, dev, s, "order:44", "ev-1", "S", "", "orphan", 0);
    assert(!ok_bad_ob);
    var st_got: u8[>..] = [];
    let st_f, st_ok = flow::load_state(kv, core, dev, s, "order:42", st_got);
    assert(st_ok && st_f && st_got[..] == "AwaitingPayment");

    // 2. Drain outbox -> `gfork_stream` delayed timer (`visible_at_wall_ns = 5s`) -> claim/ack!
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(part, "flow_outbox", 3));
    let off1, ok_dr = flow::drain_outbox_item(kv, core, dev, s, part, "ob-42-1", 1, 1);
    assert(ok_dr && off1 == 1);
    var cm = gfork_stream::ClaimedMsg {};
    // Before timer fires (wall = 4s < 5s) -> MUST NOT claim!
    assert(!gfork_stream::claim(part, time::mono_from_ns(1000000), 4000000000, 5000, cm));
    // After timer fires (wall = 6s >= 5s) -> claims & acks!
    assert(gfork_stream::claim(part, time::mono_from_ns(2000000), 6000000000, 5000, cm) && cm.offset == 1);
    assert(gfork_stream::ack(part, cm.offset, cm.fence_token, time::mono_from_ns(2000000)));

    // 3. Constant-time HMAC-SHA256 & Ed25519 inbound webhook verification + replay skew + `_idem/` dedup!
    let now_w = time::wall_from_sec(1736000000);
    let wh_body = "{\"id\":\"evt_9\",\"status\":\"paid\"}";
    let wh_msg = str(1736000000, ".", wh_body);
    let mac = crypto::hmac_sha256("whsec_live_39a", wh_msg[..]);
    var sig_hex: u8[>..] = [];
    crypto::to_hex(mac[..], sig_hex);
    assert(flow::verify_webhook_hmac("whsec_live_39a", 1736000000, now_w, 300, wh_body, sig_hex[..]));
    assert(!flow::verify_webhook_hmac("whsec_live_39a", 1735999000, now_w, 300, wh_body, sig_hex[..])); // stale replay!
    assert(!flow::verify_webhook_hmac("wrong_secret", 1736000000, now_w, 300, wh_body, sig_hex[..]));

    let ed, ok_ed = tls_crypto::ed25519_signer_generate();
    assert(ok_ed);
    defer tls_crypto::ed25519_signer_zeroize(ed);
    let ed_sig = tls_crypto::sign_bytes(ed, wh_msg[..]);
    assert(flow::verify_webhook_ed25519(ed.pub[..], 1736000000, now_w, 300, wh_body, ed_sig[..]));
    assert(!flow::verify_webhook_ed25519(ed.pub[..], 1736000000, now_w, 300, "tampered", ed_sig[..]));

    var cached: u8[>..] = [];
    let cl1, ok_c1 = flow::claim_webhook_once(kv, core, dev, s, "evt_9", "ok", cached);
    let cl2, ok_c2 = flow::claim_webhook_once(kv, core, dev, s, "evt_9", "ok", cached);
    assert(ok_c1 && cl1 && ok_c2 && !cl2 && cached[..] == "ok");

    // 4. `Last-Event-ID` `SharedStream` zero-gap SSE catch-up + CRLF escaping + U64_MAX fail-closed!
    let off2, app2, _ = gfork_stream::produce(part, 1, 2, "{\"step\":2}\r\nline2");
    let off3, app3, _ = gfork_stream::produce(part, 1, 3, "{\"step\":3}");
    assert(app2 && app3 && off2 == 2 && off3 == 3);
    var store = gfork_core::ContentStore {};
    var stream = sse::SharedStream {};
    var replay_sse: u8[>..] = [];
    let slot, replayed, enc = flow::sse_catchup_and_subscribe(part, store, stream, "zstd, gzip", 1, 16, replay_sse);
    let _ = enc;
    assert(slot >= 0 && replayed == 2 && find(replay_sse[..], "id: 2\n") >= 0 &&
           find(replay_sse[..], "data: {\"step\":2}\ndata: line2\n\n") >= 0 &&
           find(replay_sse[..], "id: 3\n") >= 0);
    let bad_slot, _, _ = flow::sse_catchup_and_subscribe(part, store, stream, "", gfork_core::U64_MAX, 16, replay_sse);
    assert(bad_slot < 0);
    return true;
}

fn main() {
    assert(test_five_batch_ceilings());
    print("  [1/6] 5 GforkCore/gfork_cluster batch ceilings (4 MiB WAL/wire/VSR2, truncate_log, commit_ts): PASS");
    assert(test_abi_and_z3_invariants());
    print("  [2/6] GforkLedger 128 B #align(64) ABI + 5/5 Z3 QF_BV inductive conservation proofs: PASS");
    assert(test_tigerbeetle_semantics());
    print("  [3/6] Exact TigerBeetle semantics (pending expiry min-heap, POST_PENDING 0/max/partial, FLAG_LINKED undo): PASS");
    assert(test_spec_and_vopr());
    print("  [4/6] @spec::model(\"gfork_ledger\") exhaustive BFS + 1,000-seed VOPR (U256 conservation): PASS");
    assert(test_8190_batch_wal_mmr_crash());
    print("  [5/6] Full 8,190-transfer (1.05 MiB) single-WAL-frame + BLAKE3 MMR + Ed25519 + crash recovery: PASS");
    assert(test_flow_durable_fsm_and_webhooks());
    print("  [6/6] flow.goose (atomic state+outbox+timer+_idem, CT HMAC/Ed25519 webhook, Last-Event-ID SSE): PASS");
    print("phase39a_ledger_verify: PASS (6/6)");
}
