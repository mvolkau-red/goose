// Demo #1 (`CP-148`): "$15-$36/mo Unkillable 3-Node VSR Fintech Ledger + Live SSE Push"
// Demonstrates:
//   - 3-node VSR quorum-committed double-entry `gfork_ledger` (128 B accounts/transfers, global conservation)
//   - Primary crash + automatic view-change failover + S3/R2 DR backup & lazy restore (`0` lost transfers!)
//   - Live SSE catch-up & fan-out over `gfork_stream` + `sse::SharedStream` (`flow::sse_catchup_and_subscribe`)
import std, sim, time, tls_crypto, storage_sim, gfork_core, gfork_ledger, gfork_vsr, gfork_stream, merkle_log, trace_ir, s3_dr, sse, flow;

fn deliver_all_vsr(r0: gfork_vsr::VsrReplica&, r1: gfork_vsr::VsrReplica&, r2: gfork_vsr::VsrReplica&,
                   c0: gfork_core::GforkCore&, c1: gfork_core::GforkCore&, c2: gfork_core::GforkCore&,
                   d0: storage_sim::SimBlockDev&, d1: storage_sim::SimBlockDev&, d2: storage_sim::SimBlockDev&,
                   m0: merkle_log::MerkleLog&, m1: merkle_log::MerkleLog&, m2: merkle_log::MerkleLog&,
                   net: gfork_vsr::VsrNet&, s: sim::Sim&, tr: trace_ir::TraceLog&,
                   alive: const bool[:], now: time::MonoNs) {
    var rounds: i64 = 0;
    while net.queue.len > 0 && rounds < 32 {
        rounds += 1;
        var q: gfork_vsr::VsrMsg[>..] = [];
        for m in net.queue { q.push(m); }
        var arena: u8[>..] = [];
        arena.append(net.arena[..]);
        net.queue.clear();
        net.arena.clear();
        for m in q {
            let dst = m.to_id;
            if dst < 0 || dst >= 3 || !alive[dst] { continue; }
            let mk = arena[m.k_off..m.k_off + m.k_len];
            let mv = arena[m.v_off..m.v_off + m.v_len];
            if dst == 0 {
                let _ = gfork_vsr::handle_msg(r0, c0, d0, m0, net, s, m, mk, mv, tr, now);
            } else if dst == 1 {
                let _ = gfork_vsr::handle_msg(r1, c1, d1, m1, net, s, m, mk, mv, tr, now);
            } else {
                let _ = gfork_vsr::handle_msg(r2, c2, d2, m2, net, s, m, mk, mv, tr, now);
            }
        }
    }
}

pure fn demo1_quorum_size(n: u32) -> u32
requires n >= 1 && n <= 15
ensures result == (n / 2) + 1 && result <= n {
    return (n / 2) + 1;
}

fn main() {
    var s = sim::Sim {}; sim::init_seed(s, 451, 10000);
    var tr = trace_ir::TraceLog { enabled: false };
    var vnet = gfork_vsr::VsrNet {}; gfork_vsr::net_init(vnet, 3);
    var dev0 = storage_sim::SimBlockDev {}; var dev1 = storage_sim::SimBlockDev {}; var dev2 = storage_sim::SimBlockDev {};
    var core0 = gfork_core::GforkCore {}; var core1 = gfork_core::GforkCore {}; var core2 = gfork_core::GforkCore {};
    var rep0 = gfork_vsr::VsrReplica {}; var rep1 = gfork_vsr::VsrReplica {}; var rep2 = gfork_vsr::VsrReplica {};
    var mlog0 = merkle_log::MerkleLog {}; var mlog1 = merkle_log::MerkleLog {}; var mlog2 = merkle_log::MerkleLog {};
    let t0 = time::MonoNs { ns: 1000 * time::NS_PER_MS };
    assert(gfork_core::open_sim(core0, dev0, s));
    assert(gfork_core::open_sim(core1, dev1, s));
    assert(gfork_core::open_sim(core2, dev2, s));
    gfork_vsr::replica_init_durable(rep0, 0, 3, demo1_quorum_size(3), false, false, 0, t0);
    gfork_vsr::replica_init_durable(rep1, 1, 3, 2, false, false, 0, t0);
    gfork_vsr::replica_init_durable(rep2, 2, 3, 2, false, false, 0, t0);
    var alive: bool[3] = [true, true, true];

    // 1. Seed 4 fintech accounts (Vault + 3 user wallets) with strict conservation!
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 1024, 4096);
    let accts: gfork_ledger::Account[4] = [
        gfork_ledger::Account { id: U128 { lo: 1, hi: 0 }, ledger: 1, code: 100, .. },
        gfork_ledger::Account { id: U128 { lo: 2, hi: 0 }, ledger: 1, code: 200, .. },
        gfork_ledger::Account { id: U128 { lo: 3, hi: 0 }, ledger: 1, code: 200, .. },
        gfork_ledger::Account { id: U128 { lo: 4, hi: 0 }, ledger: 1, code: 200, .. },
    ];
    var aerrs: gfork_ledger::BatchResult[>..] = [];
    let al, aok_n, aok = gfork_ledger::commit_accounts(eng, core0, dev0, s, accts[..], 100, aerrs);
    assert(aok && aok_n == 4 && al > 0);
    var aenc: u8[>..] = [];
    gfork_ledger::encode_accounts_batch(accts[..], 100, aenc);
    let op1, _ = gfork_vsr::propose_batch_durable(rep0, core0, dev0, vnet, s, 1, "accts:0", aenc[..], 100, tr, t0);
    assert(op1 == 1);
    deliver_all_vsr(rep0, rep1, rep2, core0, core1, core2, dev0, dev1, dev2, mlog0, mlog1, mlog2, vnet, s, tr, alive[..], t0);
    assert(rep0.state.commit_no == 1 && rep1.state.commit_no == 1 && rep2.state.commit_no == 1);

    // 2. Commit 50 double-entry transfers through VSR quorum + publish live SSE ledger feed!
    var xfrs: gfork_ledger::Transfer[>..] = [];
    for k in 0..50 {
        let dst_id: u64 = (2 + (k % 3)) as! u64;
        xfrs.push(gfork_ledger::Transfer {
            id: U128 { lo: (1000 + k) as! u64, hi: 0 },
            debit_account_id: U128 { lo: 1, hi: 0 },
            credit_account_id: U128 { lo: dst_id, hi: 0 },
            amount: U128 { lo: 500, hi: 0 }, ledger: 1, code: 1, ..
        });
    }
    var xerrs: gfork_ledger::BatchResult[>..] = [];
    let xl, xok_n, xok = gfork_ledger::commit_transfers(eng, core0, dev0, s, xfrs[..], 200, xerrs);
    assert(xok && xok_n == 50 && xl > al && gfork_ledger::audit_global_conservation(eng));
    var xenc: u8[>..] = [];
    gfork_ledger::encode_transfers_batch(xfrs[..], 200, xenc);
    let op2, _ = gfork_vsr::propose_batch_durable(rep0, core0, dev0, vnet, s, 1, "xfrs:1", xenc[..], 200, tr, t0);
    assert(op2 == 2);
    deliver_all_vsr(rep0, rep1, rep2, core0, core1, core2, dev0, dev1, dev2, mlog0, mlog1, mlog2, vnet, s, tr, alive[..], t0);
    assert(rep0.state.commit_no == 2 && rep1.state.commit_no == 2);

    // 3. Simulate `kill -9` of Primary (node 0) -> automatic view change elects node 1 primary,
    //    AND backup S3/R2 DR snapshot restores cleanly into a fresh cold node (`s3_dr::restore_from_s3`) with 0 lost transfers!
    alive[0] = false;
    let t_vc = time::MonoNs { ns: 6000 * time::NS_PER_MS };
    gfork_vsr::tick_monotonic_mono_durable(rep1, core1, dev1, t_vc, vnet, s, tr);
    gfork_vsr::tick_monotonic_mono_durable(rep2, core2, dev2, t_vc, vnet, s, tr);
    deliver_all_vsr(rep0, rep1, rep2, core0, core1, core2, dev0, dev1, dev2, mlog0, mlog1, mlog2, vnet, s, tr, alive[..], t_vc);
    assert(rep1.state.view >= 1 && gfork_vsr::is_primary(rep1) && rep1.state.commit_no == 2);

    var s3 = storage_sim::SimS3 {};
    let sg, ok_sg = tls_crypto::ed25519_signer_generate();
    defer tls_crypto::ed25519_signer_zeroize(sg);
    assert(ok_sg);
    var aead = s3_dr::AeadCfg {};
    var man = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core1, dev1, s, s3, sg, aead, "prod-ledger", time::WallSec { sec: 1700000000 }, man));
    assert(man.max_lsn > 0);
    var dr_dev = storage_sim::SimBlockDev {};
    var dr_core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(dr_core, dr_dev, s));
    var dr_h = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(dr_h, dr_core, dr_dev, s, s3, sg, aead, "prod-ledger", man.max_lsn));
    assert(dr_h.max_lsn == man.max_lsn);

    // 4. Live SSE push stream for dashboards (`flow::sse_catchup_and_subscribe`)!
    var spart = gfork_stream::StreamPartition {};
    assert(gfork_stream::partition_init(spart, "ledger-feed"));
    let _, ok_s1, _ = gfork_stream::produce(spart, 1, 1, "{\"xfr\":1000,\"amt\":500}");
    let _, ok_s2, _ = gfork_stream::produce(spart, 1, 2, "{\"xfr\":1049,\"amt\":500}");
    assert(ok_s1 && ok_s2);
    var stream = sse::SharedStream {};
    var replay: u8[>..] = [];
    let sub_id, replayed, _ = flow::sse_catchup_and_subscribe(spart, s3, stream, "", 0, 10, replay);
    assert(sub_id >= 0 && replayed == 2 && find(replay[..], "1049") >= 0);

    print("PASS: demo1_vsr_fintech_ledger (50 transfers quorum-committed, 0 lost on primary kill, conservation=true)");
}
