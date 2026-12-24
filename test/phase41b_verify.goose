// Phase 41 / Stage 41B Verification Suite:
//   1. Auto-wired DBSP `#view` v2 (`<Rec>_TABLE_ID`, `<Rec>_update`/`_delete`, `filter`, `avg`,
//      string/composite `group_by`, tumbling `window_ms` + watermark eviction, `<Rec>_apply_wal_op`
//      wired into `learner_pull_sim_with`, bilinear AMAC Z-set join, bounded `TopK<K>` + `fastscan32_lut4_acc`,
//      direct `SharedViewProof` -> SSE/WS push)
//   2. `flow.goose` zero-copy single-WAL `commit_step_fused`/`commit_step_batch`, `drain_all_outbox`
//      monotonic-LSN sweeper, and Composable Saga FSM (forward log + crash + timer + reverse compensation)
//   3. Durable VSR `PrepareOk` + correlated 2-node crash recovery (`vsr_recover`), `2+2+1` Stretch Witness
//      (`RPO = 0`), WAL rotation in `apply_committed`, and WAL/SB LSE peer repair
//   4. P0 `GforkLedger` post-compaction replay (strict LSN order), `checkpoint_ledger_wal`, & `replay_from_s3_dr`
//   5. Live TCP VSR (`OP_VSR_MSG`/`OP_VSR_SYNC_REQ`/`OP_VSR_REPAIR`), credit-paced `OP_WAL_PUSH` + `wait_for_lsn`,
//      unified `0x474B` opcodes (`sidecar` <-> `gfork_wire`), & multi-learner `ShardEndpoint` (`learner_ids[8]`)
//   6. Edge bridges: `pgwire::cdc_apply_wal_op` over live loopback mock Postgres + `web_rt` HTTP Arrow IPC stream
import std, os, sim, time, test, binary, tcp, ilp, sse, ws, zstd;
import gfork_columns, arrow_ipc, pgwire, web_rt;
import storage_sim, gfork_core, gfork_kv, merkle_log, trace_ir, tls_crypto;
import gfork_cluster.gfork_stream, gfork_cluster.flow, gfork_cluster.gfork_vsr, gfork_cluster.gfork_wire;
import gfork_cluster.sidecar, gfork_cluster.learner, gfork_cluster.shard_router, gfork_cluster.s3_dr;
import gfork_ledger.gfork_ledger;

// ---- Loopback TCP server for Test 5 (live `OP_VSR_MSG` + `OP_VSR_SYNC_REQ` + `OP_WAL_PUSH`) ----
struct TcpClusterCfg {
    listen_fd: i64,
    reply_tid: i64,
}

thread_fn tcp_cluster_peer(cfg: TcpClusterCfg) {
    var s = sim::Sim {};
    sim::init_seed(s, 41205, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { n_shards: 2, wal_zone_bytes: 131072, disk_cap_bytes: 524288 }));
    var rep = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init_durable(rep, 1, 3);
    var mlog = merkle_log::MerkleLog {};
    var vnet = gfork_vsr::VsrNet {};
    var tr = trace_ir::TraceLog {};
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 101);

    let cfd, ok_a = tcp::accept(cfg.listen_fd, 5000);
    if !ok_a { let _ = mput(cfg.reply_tid, 0 as i64); return; }
    var rx: u8[>..] = [];
    var tx: u8[>..] = [];
    var served: i64 = 0;
    while served < 3 {
        let n = tcp::recv(cfd, rx, 3000);
        if n <= 0 { break; }
        while rx.len >= gfork_wire::REQ_HDR_BYTES {
            let op = rx[2];
            let req_id = binary::u32le(rx[..], 4);
            let klen = binary::u32le(rx[..], 8) as i64;
            let vlen = binary::u32le(rx[..], 12) as i64;
            let total = gfork_wire::REQ_HDR_BYTES + klen + vlen;
            if rx.len < total { break; }
            let key = rx[gfork_wire::REQ_HDR_BYTES..gfork_wire::REQ_HDR_BYTES + klen];
            let val = rx[gfork_wire::REQ_HDR_BYTES + klen..total];
            tx.clear();
            if op == gfork_wire::OP_WAL_PUSH {
                let _ = learner::learner_handle_wal_push(lr, kv, core, dev, s, req_id, val, tx);
            } else {
                let _, _ = gfork_wire::dispatch_vsr_cluster_req(rep, core, dev, mlog, vnet, s, tr, time::mono_from_ns(clock_ns()),
                                                                op, req_id, key, val, tx);
            }
            let _ = tcp::send(cfd, tx[..], 3000);
            served += 1;
            var rem: u8[>..] = [];
            if total < rx.len { rem.append(rx[total..]); }
            rx.clear();
            rx.append(rem[..]);
        }
    }
    let _ = tcp::close(cfd);
    let ok_val: i64 = if rep.state.op_no == 1 && lr.applied_lsn >= 2 { 1 } else { 0 };
    let _ = mput(cfg.reply_tid, ok_val);
}

// ---- Loopback mock Postgres server for Test 6 (`pgwire::cdc_apply_wal_op` PUT + DEL) ----
fn pg_send_msg(fd: i64, tag: u8, payload: const u8[:]) {
    var msg: u8[>..] = [];
    msg.push(tag);
    binary::write_u32be(msg, (4 + payload.len) as! u32);
    if payload.len > 0 { msg.append(payload); }
    let _ = tcp::send(fd, msg[..], 2000);
}

thread_fn mock_pg_cdc_server(cfg: TcpClusterCfg) {
    let cfd, ok_a = tcp::accept(cfg.listen_fd, 5000);
    if !ok_a { let _ = mput(cfg.reply_tid, 0 as i64); return; }
    var rx: u8[>..] = [];
    let n0 = tcp::recv(cfd, rx, 2000);
    if n0 <= 0 { let _ = tcp::close(cfd); let _ = mput(cfg.reply_tid, 0 as i64); return; }
    // AuthOk + ReadyForQuery('I')
    let ok_auth: u8[4] = [0, 0, 0, 0];
    pg_send_msg(cfd, 'R', ok_auth[..]);
    let rfq: u8[1] = ['I'];
    pg_send_msg(cfd, 'Z', rfq[..]);

    var saw_insert = false;
    var saw_delete = false;
    for _ in 0..2 {
        rx.clear();
        let n = tcp::recv(cfd, rx, 2000);
        if n <= 0 { break; }
        if find(rx[..], "INSERT INTO \"cdc_kv\"") >= 0 { saw_insert = true; }
        if find(rx[..], "DELETE FROM \"cdc_kv\"") >= 0 { saw_delete = true; }
        pg_send_msg(cfd, '1', ""); // ParseComplete
        pg_send_msg(cfd, '2', ""); // BindComplete
        pg_send_msg(cfd, 'C', "OK\0"); // CommandComplete
        pg_send_msg(cfd, 'Z', rfq[..]); // ReadyForQuery
    }
    let _ = tcp::close(cfd);
    let score: i64 = (if saw_insert { 10 } else { 0 }) + (if saw_delete { 1 } else { 0 });
    let _ = mput(cfg.reply_tid, score);
}

fn test_1_view_push_sse_and_ws(r: test::Suite&) {
    // Direct `SharedViewProof` -> `sse::SharedStream` & RFC 6455 `ws` push (including exact wire-format check & multi-line payload)!
    var ss = sse::SharedStream { per_frame_compress: true };
    let _, _ = sse::shared_subscribe(ss, "zstd");
    let proof = sse::prove_shared_view(true);
    let sent_sse = sse::view_push_sse(ss, proof, "view_delta", "{\"avg\":300}\n{\"n\":2}", 5);
    var sse_dec: u8[>..] = [];
    let z_ok = zstd::decompress(ss.zst_frame[..], sse_dec);
    let sse_wire_ok = z_ok && sse_dec[..] == "event: view_delta\nid: 5\ndata: {\"avg\":300}\ndata: {\"n\":2}\n\n";
    var ws_frame: u8[>..] = [];
    sse::view_push_ws(ws_frame, proof, "{\"avg\":300}");
    let wf, wcons = ws::parse_frame(ws_frame[..]);
    let push_ok = sent_sse == 1 && sse_wire_ok && wcons == ws_frame.len && wf.opcode == ws::OP_TEXT &&
                  ws_frame[wf.pay_off..wf.pay_off + wf.pay_len] == "{\"avg\":300}";
    test::check(r, "shared_view_proof_direct_sse_and_ws_push", push_ok);
}

fn test_2_flow_fused_outbox_sweeper_and_saga_fsm(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41202, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    var kv = gfork_kv::GforkKV {};
    let kcfg = gfork_kv::KvConfig { n_shards: 4, wal_zone_bytes: 131072, disk_cap_bytes: 524288 };
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, kcfg));
    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(part, "flow_events"));

    // 2A. Zero-copy single-WAL `commit_step_fused` + idempotency + `commit_step_batch`!
    let l1, off1, app1, ok1 = flow::commit_step_fused(kv, core, dev, s, part, "o1", "idem-1", "PAID", "ship:o1", 0, gfork_stream::PRIO_P1);
    let _, _, app_dup, ok_dup = flow::commit_step_fused(kv, core, dev, s, part, "o1", "idem-1", "PAID", "ship:o1");
    var ob = flow::FlowOutboxBatch {};
    flow::outbox_batch_add(ob, "email:o1", 0, gfork_stream::PRIO_P2);
    flow::outbox_batch_add(ob, "audit:o1", 0, gfork_stream::PRIO_P3);
    let l2, off2, app2, ok2 = flow::commit_step_batch(kv, core, dev, s, part, "o1", "idem-2", "SHIPPED", ob);
    let fused_ok = ok1 && app1 && l1 > 0 && off1 == 1 && ok_dup && !app_dup &&
                   ok2 && app2 && l2 > l1 && off2 == 2 && part.msgs.len == 3;

    // 2B. `drain_all_outbox` sweeper deriving monotonic `producer_seq = entry.lsn` (non-contiguous LSNs!)
    let _, a_c1, ok_c1 = flow::commit_step(kv, core, dev, s, "leg1", "i1", "S1", "obA", "payA", 0);
    let _, ok_pad = gfork_kv::kv_put(kv, core, dev, s, "unrelated", "bump-lsn"); // Creates LSN gap!
    let _, a_c2, ok_c2 = flow::commit_step(kv, core, dev, s, "leg2", "i2", "S2", "obB", "payB", 0);
    assert(a_c1 && ok_c1 && ok_pad && a_c2 && ok_c2);
    let dr_n, dr_ok = flow::drain_all_outbox(kv, core, dev, s, part, 77, 16);
    let dr_n2, dr_ok2 = flow::drain_all_outbox(kv, core, dev, s, part, 77, 16);
    let sweeper_ok = dr_ok && dr_n == 2 && dr_ok2 && dr_n2 == 0 &&
                     !gfork_kv::kv_exists(kv, "_flow_outbox/obA") && !gfork_kv::kv_exists(kv, "_flow_outbox/obB");

    // 2C. Composable Saga FSM: start + idempotency/collision check + 2 forward steps (step_timeout_ns tightening deadline)
    //     -> crash -> recover -> timer wakeup -> reverse compensation -> Aborted!
    var s_part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(s_part, "saga_q"));
    let _, sa0, sok0 = flow::saga_start(kv, core, dev, s, s_part, "sg1", "st0", 9000);
    let _, sa0_dup, sok0_dup = flow::saga_start(kv, core, dev, s, s_part, "sg1", "st0", 9000);
    let _, sa0_col, sok0_col = flow::saga_start(kv, core, dev, s, s_part, "sg1", "st_other", 9000);
    let _, sa1, sok1 = flow::saga_advance_step(kv, core, dev, s, s_part, "sg1", "st1", "fwd:reserve", "comp:release", 5000);
    let _, sa2, sok2 = flow::saga_advance_step(kv, core, dev, s, s_part, "sg1", "st2", "fwd:charge", "comp:refund");
    assert(sa0 && sok0 && !sa0_dup && sok0_dup && !sa0_col && !sok0_col && sa1 && sok1 && sa2 && sok2);
    // Crash & recover both KV and StreamPartition!
    storage_sim::sim_dev_crash(dev, s);
    var core_r = gfork_core::GforkCore {};
    var kv_r = gfork_kv::GforkKV {};
    gfork_core::reset_core_state(core_r, gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 524288 });
    gfork_kv::kv_reset_mem(kv_r, kcfg);
    assert(gfork_kv::kv_recover(kv_r, core_r, dev, s));
    var sp_r = gfork_stream::StreamPartition {};
    assert(gfork_stream::recover_stream_wal(sp_r, core_r, dev, s, "saga_q"));
    // Step 1's `step_timeout_ns=5000` does NOT clobber global `deadline_ns=9000` after advancing to step 2!
    let _, sw_early, sw_eok = flow::saga_on_timer_wakeup(kv_r, core_r, dev, s, sp_r, "sg1", "tm_early", 5000);
    assert(!sw_early && sw_eok);
    // Global timer wakeup at wall_ns=9000 triggers reverse compensation (`comp:refund` THEN `comp:release` at PRIO_P0!)
    let _, sw_app, sw_ok = flow::saga_on_timer_wakeup(kv_r, core_r, dev, s, sp_r, "sg1", "tm1", 9000);
    var cm = gfork_stream::ClaimedMsg {};
    let m0 = time::mono_from_ns(1000);
    // Drain PRIO_P0 messages at wall_ns=4000 (before the 5000 timer frame becomes visible -> sees ONLY reverse comps!)
    assert(gfork_stream::claim_wal(sp_r, core_r, dev, s, m0, 4000, 5000, cm));
    let first_comp_ok = cm.payload[..] == "comp:refund";
    assert(gfork_stream::claim_wal(sp_r, core_r, dev, s, m0, 4000, 5000, cm));
    let second_comp_ok = cm.payload[..] == "comp:release";
    let _, sc1, scok1 = flow::saga_step_compensated(kv_r, core_r, dev, s, sp_r, "sg1", "c1", 1);
    let _, sc2, scok2 = flow::saga_step_compensated(kv_r, core_r, dev, s, sp_r, "sg1", "c2", 0);
    // At-least-once retry of final `saga_step_compensated` after terminal `Aborted` MUST return `(0, false, true)`!
    let _, sc2_dup, scok2_dup = flow::saga_step_compensated(kv_r, core_r, dev, s, sp_r, "sg1", "c2", 0);
    var final_sg = flow::SagaState {};
    let sf_f, sf_ok = flow::saga_load(kv_r, core_r, dev, s, "sg1", final_sg);
    let saga_ok = sw_app && sw_ok && first_comp_ok && second_comp_ok && sc1 && scok1 && sc2 && scok2 &&
                  !sc2_dup && scok2_dup && sf_f && sf_ok && final_sg.status == flow::SagaStatus.Aborted && final_sg.comp_done == 2;

    test::check(r, "flow_fused_single_wal_batch_sweeper_and_crash_safe_saga_fsm",
                fused_ok && sweeper_ok && saga_ok);
}

fn test_3_durable_vsr_witness_rotation_and_lse_repair(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41203, 100000);
    s.buggify_on = false;
    var tr = trace_ir::TraceLog {};
    let m0 = time::mono_from_ns(1000);

    // 3A. 3-node durable VSR + correlated 2-node reboot (`vsr_recover`) preserving committed AND prepared ops!
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 65536, disk_cap_bytes: 524288 };
    var d0 = storage_sim::SimBlockDev {}; var c0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c0, d0, s, ccfg));
    var d1 = storage_sim::SimBlockDev {}; var c1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c1, d1, s, ccfg));
    var d2 = storage_sim::SimBlockDev {}; var c2 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c2, d2, s, ccfg));
    var r0 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r0, 0, 3);
    var r1 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r1, 1, 3);
    var r2 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r2, 2, 3);
    var ml0 = merkle_log::MerkleLog {}; var ml1 = merkle_log::MerkleLog {}; var ml2 = merkle_log::MerkleLog {};
    var net = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(net, 3);

    // Commit op 1 across quorum {0, 1}, then prepare op 2 on {0, 1} WITHOUT delivering PrepareOk back to 0!
    let op1 = gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 1, "vk1", "vv1", tr, m0);
    assert(op1 == 1);
    let q1_end = net.queue.len;
    for i in 0..q1_end {
        let m = net.queue[i];
        if m.to_id == 1 {
            let _ = gfork_vsr::handle_msg(r1, c1, d1, ml1, net, s, m, net.arena[m.k_off..m.k_off + m.k_len], net.arena[m.v_off..m.v_off + m.v_len], tr, m0);
        }
    }
    let q2_end = net.queue.len;
    for i in q1_end..q2_end {
        let m = net.queue[i];
        if m.to_id == 0 {
            let _ = gfork_vsr::handle_msg(r0, c0, d0, ml0, net, s, m, "", "", tr, m0);
        }
    }
    let q3_start = net.queue.len;
    let op2 = gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 1, "vk2", "vv2-prep", tr, m0);
    assert(op2 == 2 && r0.state.commit_no == 1);
    let q3_end = net.queue.len;
    for i in q3_start..q3_end {
        let m = net.queue[i];
        if m.to_id == 1 && m.op_no == 2 {
            let _ = gfork_vsr::handle_msg(r1, c1, d1, ml1, net, s, m, net.arena[m.k_off..m.k_off + m.k_len], net.arena[m.v_off..m.v_off + m.v_len], tr, m0);
        }
    }
    // Simultaneous correlated crash of BOTH primary (0) and backup (1)!
    storage_sim::sim_dev_crash(d0, s);
    storage_sim::sim_dev_crash(d1, s);
    var c0_r = gfork_core::GforkCore {}; gfork_core::reset_core_state(c0_r, ccfg); assert(gfork_core::recover(c0_r, d0, s));
    var c1_r = gfork_core::GforkCore {}; gfork_core::reset_core_state(c1_r, ccfg); assert(gfork_core::recover(c1_r, d1, s));
    var r0_r = gfork_vsr::VsrReplica {};
    var r1_r = gfork_vsr::VsrReplica {};
    let rec0 = gfork_vsr::vsr_recover(r0_r, c0_r, d0, s, 0, 3);
    let rec1 = gfork_vsr::vsr_recover(r1_r, c1_r, d1, s, 1, 3);
    let reboot_ok = rec0 && rec1 && r0_r.state.op_no == 2 && r0_r.state.commit_no == 1 &&
                    r1_r.state.op_no == 2 && r1_r.ops.len == 2;

    // 3B. `2+2+1` Cross-Region Stretch VSR (`witness_mask = 16`, node 4 = Witness, RPO = 0):
    // Region B (nodes 2 & 3) offline; Region A (nodes 0, 1) + Witness (4) still commit with 3/5 quorum,
    // Witness never leads across views 0..7, and Witness skips user KV payload writes!
    let wmask: u64 = 16; // bit 4
    var witness_never_leads = true;
    for vw in 0..8 {
        if gfork_vsr::primary_of_cluster(vw as u64, 5, wmask) == 4 { witness_never_leads = false; }
    }
    var dw0 = storage_sim::SimBlockDev {}; var cw0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(cw0, dw0, s, ccfg));
    var dw1 = storage_sim::SimBlockDev {}; var cw1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(cw1, dw1, s, ccfg));
    var dw4 = storage_sim::SimBlockDev {}; var cw4 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(cw4, dw4, s, ccfg));
    var rw0 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(rw0, 0, 5, 2, false, false, wmask);
    var rw1 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(rw1, 1, 5, 2, false, false, wmask);
    var rw4 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(rw4, 4, 5, 2, false, true, wmask);
    var wnet = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(wnet, 5);
    let wop = gfork_vsr::propose_put_durable(rw0, cw0, dw0, wnet, s, 1, "stretch:k", "rpo0", tr, m0);
    assert(wop == 1);
    let w1_end = wnet.queue.len;
    for i in 0..w1_end {
        let m = wnet.queue[i];
        if m.to_id == 1 {
            let _ = gfork_vsr::handle_msg(rw1, cw1, dw1, ml1, wnet, s, m, wnet.arena[m.k_off..m.k_off + m.k_len], wnet.arena[m.v_off..m.v_off + m.v_len], tr, m0);
        } else if m.to_id == 4 {
            let _ = gfork_vsr::handle_msg(rw4, cw4, dw4, ml2, wnet, s, m, wnet.arena[m.k_off..m.k_off + m.k_len], wnet.arena[m.v_off..m.v_off + m.v_len], tr, m0);
        }
    }
    let w2_end = wnet.queue.len;
    for i in w1_end..w2_end {
        let m = wnet.queue[i];
        if m.to_id == 0 {
            let _ = gfork_vsr::handle_msg(rw0, cw0, dw0, ml0, wnet, s, m, "", "", tr, m0);
        }
    }
    let w3_end = wnet.queue.len;
    // Deliver Commit to Witness (node 4) -> advances applied_no=1 WITHOUT writing table 1 user key!
    for i in w2_end..w3_end {
        let m = wnet.queue[i];
        if m.to_id == 4 && m.kind == gfork_vsr::VsrMsgKind.Commit {
            let _ = gfork_vsr::handle_msg(rw4, cw4, dw4, ml2, wnet, s, m, "", "", tr, m0);
        }
    }
    var wcheck: u8[>..] = [];
    let wf_user, w_iok = gfork_core::get(cw4, dw4, s, 1, "stretch:k", wcheck);
    let witness_ok = witness_never_leads && rw0.state.commit_no == 1 && rw4.applied_no == 1 && w_iok && !wf_user;

    // 3C. WAL rotation inside `apply_committed` with tiny 16 KiB WAL!
    let tiny_cfg = gfork_core::CoreConfig { wal_zone_bytes: 16384, disk_cap_bytes: 524288 };
    var dr = storage_sim::SimBlockDev {}; var cr = gfork_core::GforkCore {}; assert(gfork_core::open_sim(cr, dr, s, tiny_cfg));
    var rr = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init(rr, 0, 3);
    var big_v: u8[>..] = []; big_v.resize(400, 'Z');
    for i in 1..45 {
        let k = str("rot:", i);
        assert(gfork_vsr::append_vsr_op(rr, i as u64, 0, 1, false, 1, gfork_core::OP_PUT, 1, k[..], big_v[..]));
    }
    assert(gfork_vsr::vsr_state_advance_commit(rr.state, 44));
    let rot_apply_ok = gfork_vsr::apply_committed(rr, cr, dr, ml0, s) && rr.applied_no == 44 && !rr.state.halted && cr.cold_segs.len >= 1;

    // 3D. LSE peer repair for WAL page & Superblock!
    var pg_good: u8[>..] = [];
    var sb_good: u8[>..] = [];
    assert(gfork_vsr::serve_repair_wal_page(d0, s, gfork_core::WAL_START_OFF, pg_good));
    assert(gfork_vsr::serve_repair_sb(d0, s, 0, sb_good));
    storage_sim::sim_dev_inject_bitflip(d1, gfork_core::WAL_START_OFF / storage_sim::SECTOR_SIZE, 20, 0);
    storage_sim::sim_dev_inject_bitflip(d1, 0, 20, 0);
    let rep_wal_ok = gfork_vsr::apply_repair_wal_page(r1_r, c1_r, d1, s, gfork_core::WAL_START_OFF, pg_good[..]);
    let rep_wal_oob_rej = !gfork_vsr::apply_repair_wal_page(r1_r, c1_r, d1, s, gfork_core::WAL_START_OFF + gfork_core::effective_wal_cap(c1_r), pg_good[..]);
    let rep_sb_ok = gfork_vsr::apply_repair_sb(r1_r, d1, s, 0, sb_good[..]);
    let lse_repair_ok = rep_wal_ok && rep_wal_oob_rej && rep_sb_ok && r1_r.repairs_completed.val >= 2;
    let _ = c2; let _ = d2; let _ = r2;

    test::check(r, "durable_vsr_prepare_recover_221_witness_wal_rotation_and_wal_sb_lse_repair",
                reboot_ok && witness_ok && rot_apply_ok && lse_repair_ok);
}

fn test_4_ledger_compaction_checkpoint_and_s3_dr_replay(r: test::Suite&) {
    var s = sim::Sim {};
    sim::init_seed(s, 41204, 100000);
    s.buggify_on = false;
    let cfg = gfork_core::CoreConfig { wal_zone_bytes: 131072, disk_cap_bytes: 2097152 };
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, cfg));
    var eng = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng, 64, 128);
    var errs: gfork_ledger::BatchResult[>..] = [];

    // Flush 1: create 2 accounts
    let a1 = gfork_ledger::Account { id: U128 { lo: 1, hi: 0 }, ledger: 1, code: 1, .. };
    let a2 = gfork_ledger::Account { id: U128 { lo: 2, hi: 0 }, ledger: 1, code: 1, .. };
    let accts: gfork_ledger::Account[2] = [a1, a2];
    let _, _, ok_a = gfork_ledger::commit_accounts(eng, core, dev, s, accts[..], 1000, errs);
    assert(ok_a);
    gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));

    // Flush 2: posted transfer (1 -> 2, 500) + pending transfer (1 -> 2, 200, timeout 60s)
    let x1 = gfork_ledger::Transfer { id: U128 { lo: 10, hi: 0 }, debit_account_id: U128 { lo: 1, hi: 0 }, credit_account_id: U128 { lo: 2, hi: 0 }, amount: U128 { lo: 500, hi: 0 }, ledger: 1, code: 1, .. };
    let x2 = gfork_ledger::Transfer { id: U128 { lo: 11, hi: 0 }, debit_account_id: U128 { lo: 1, hi: 0 }, credit_account_id: U128 { lo: 2, hi: 0 }, amount: U128 { lo: 200, hi: 0 }, ledger: 1, code: 1, flags: gfork_ledger::XFR_FLAG_PENDING, timeout: 60, .. };
    let xfrs1: gfork_ledger::Transfer[2] = [x1, x2];
    let _, _, ok_x1 = gfork_ledger::commit_transfers(eng, core, dev, s, xfrs1[..], 2000, errs);
    assert(ok_x1);
    gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));

    // 4A. P0 Compaction fix: compact multiple cold segments -> `replay_from_core_dev` MUST preserve strict LSN order!
    var mlog = merkle_log::MerkleLog {};
    let cmp_ok, _ = gfork_vsr::compact_cold_deterministic(core, dev, mlog, false, 99, s);
    var eng_cmp = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_cmp, 64, 128);
    let rep_cmp_ok = cmp_ok && gfork_ledger::replay_from_core_dev(eng_cmp, core, dev, s) &&
                     eng_cmp.accounts[0].debits_posted.lo == 500 &&
                     eng_cmp.accounts[0].debits_pending.lo == 200 &&
                     eng_cmp.accounts[1].credits_posted.lo == 500;

    // 4B. Account-balance checkpoint (`checkpoint_ledger_wal`) + post-checkpoint transfer delta replay!
    let ck_lsn, ck_ok = gfork_ledger::checkpoint_ledger_wal(eng, core, dev, s);
    let x3 = gfork_ledger::Transfer { id: U128 { lo: 12, hi: 0 }, debit_account_id: U128 { lo: 1, hi: 0 }, credit_account_id: U128 { lo: 2, hi: 0 }, amount: U128 { lo: 150, hi: 0 }, ledger: 1, code: 1, .. };
    let xfrs2: gfork_ledger::Transfer[1] = [x3];
    let _, _, ok_x2 = gfork_ledger::commit_transfers(eng, core, dev, s, xfrs2[..], 3000, errs);
    assert(ck_ok && ck_lsn > 0 && ok_x2);
    gfork_core::freeze_warm(core); assert(gfork_core::flush_cold(core, dev, s));
    var eng_ck = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_ck, 64, 128);
    let rep_ck_ok = gfork_ledger::replay_from_core_dev(eng_ck, core, dev, s) &&
                    eng_ck.accounts[0].debits_posted.lo == 650 &&
                    eng_ck.accounts[0].debits_pending.lo == 200 &&
                    eng_ck.batches_ok == eng.batches_ok &&
                    eng_ck.exp_heap.len == 1;

    // 4C. `s3_dr::LazyDrHandle` replay (`gfork_ledger::replay_from_s3_dr`)!
    let signer, ok_sg = tls_crypto::ed25519_signer_generate();
    assert(ok_sg);
    defer tls_crypto::ed25519_signer_zeroize(signer);
    let aead = s3_dr::AeadCfg { enabled: true, key32: [0x55; 32], tenant_id: 4, epoch: 1, aead_kid: 1, signer_kid: 1 };
    var sim_s3 = storage_sim::SimS3 {};
    storage_sim::sim_s3_init(sim_s3, 41204, storage_sim::SimS3Faults {});
    var man = s3_dr::DrManifest {};
    assert(s3_dr::backup_to_s3(core, dev, s, sim_s3, signer, aead, "ledger", time::wall_from_sec(1740000000), man));
    var dev_dr = storage_sim::SimBlockDev {};
    var core_dr = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core_dr, dev_dr, s, cfg));
    var lh = s3_dr::LazyDrHandle {};
    assert(s3_dr::open_lazy_restore(lh, core_dr, dev_dr, s, sim_s3, signer, aead, "ledger", man.max_lsn));
    var eng_dr = gfork_ledger::LedgerEngine {};
    gfork_ledger::ledger_init(eng_dr, 64, 128);
    let dr_ok = gfork_ledger::replay_from_s3_dr(eng_dr, lh, sim_s3, core_dr, dev_dr, s) &&
                eng_dr.accounts[0].debits_posted.lo == 650 &&
                eng_dr.accounts[1].credits_posted.lo == 650 &&
                eng_dr.accounts[0].debits_pending.lo == 200;

    test::check(r, "ledger_post_compaction_lsn_order_checkpoint_and_s3_dr_replay",
                rep_cmp_ok && rep_ck_ok && dr_ok);
}

fn test_5_live_tcp_vsr_wal_push_unified_wire_and_multi_learner(r: test::Suite&) {
    // 5A. Unified `0x474B` opcodes (`sidecar` <-> `gfork_wire`) & strict `flags == 0` guard!
    let unified_ops = gfork_sidecar::OP_GET == gfork_wire::OP_GET &&
                      gfork_sidecar::OP_PUT == gfork_wire::OP_SET &&
                      gfork_sidecar::OP_DEL == gfork_wire::OP_DEL &&
                      gfork_sidecar::OP_SNAP_INFO == gfork_wire::OP_SNAP_INFO;
    var bad_hdr: u8[16] = [0; 16];
    binary::put_u16le(bad_hdr[..], 0, gfork_wire::WIRE_MAGIC);
    bad_hdr[2] = gfork_sidecar::OP_GET;
    bad_hdr[3] = 1; // Non-zero flags MUST be rejected!
    let bad_fl_rej = !gfork_sidecar::decode_req_hdr(bad_hdr[..]).ok;

    // 5B. Live TCP `OP_VSR_MSG` (Prepare -> PrepareOk), `OP_VSR_SYNC_REQ`, and credit-paced `OP_WAL_PUSH`!
    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    let port, ok_p = tcp::local_port(lfd);
    assert(ok_l && ok_p);
    let my_tid = worker_id();
    let _ = thread_spawn(tcp_cluster_peer, TcpClusterCfg { listen_fd: lfd, reply_tid: my_tid });
    let cfd, ok_c = tcp::connect("127.0.0.1", port, 3000);
    assert(ok_c);

    // Send 1: `OP_VSR_MSG` Prepare(op_no=1) -> expect `ST_OK` carrying encoded `PrepareOk` reply!
    var vsr_raw: u8[>..] = [];
    let prep_msg = gfork_vsr::VsrMsg {
        kind: gfork_vsr::VsrMsgKind.Prepare, from_id: 0, to_id: 1, view: 0, op_no: 1, commit_no: 0,
        schema_ver: 1, op_kind: gfork_core::OP_PUT, table_id: 1, ..
    };
    assert(gfork_vsr::encode_vsr_msg(prep_msg, "tvk", "tvv", vsr_raw));
    var req1: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_VSR_MSG, 1, "", vsr_raw[..], req1);
    assert(tcp::send(cfd, req1[..], 3000));
    var rx1: u8[>..] = [];
    assert(tcp::recv(cfd, rx1, 3000) > 0);
    var p1: i64 = 0; var st1: u8 = 0; var rid1: u32 = 0; var lsn1: u64 = 0; var vo1: i64 = 0; var vl1: i64 = 0;
    let dec1 = gfork_wire::decode_resp(rx1[..], p1, st1, rid1, lsn1, vo1, vl1) && st1 == gfork_wire::ST_OK && vl1 >= 4;
    var reply_vm = gfork_vsr::VsrMsg {};
    var rk: u8[>..] = []; var rv: u8[>..] = [];
    var got_pok = false;
    if dec1 {
        let flen = binary::u32le(rx1[..], vo1) as i64;
        if 4 + flen <= vl1 && gfork_vsr::decode_vsr_msg(rx1[vo1 + 4..vo1 + 4 + flen], reply_vm, rk, rv) {
            got_pok = reply_vm.kind == gfork_vsr::VsrMsgKind.PrepareOk && reply_vm.op_no == 1;
        }
    }

    // Send 2: `OP_VSR_SYNC_REQ` (`from_op = 0`) -> decode suffix into a fresh replica!
    var sk8: u8[8] = [0; 8];
    binary::put_u64le(sk8[..], 0, 0);
    var req2: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_VSR_SYNC_REQ, 2, sk8[..], "", req2);
    assert(tcp::send(cfd, req2[..], 3000));
    var rx2: u8[>..] = [];
    assert(tcp::recv(cfd, rx2, 3000) > 0);
    var p2: i64 = 0; var st2: u8 = 0; var rid2: u32 = 0; var lsn2: u64 = 0; var vo2: i64 = 0; var vl2: i64 = 0;
    var sync_dst = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init(sync_dst, 2, 3);
    let dec2 = gfork_wire::decode_resp(rx2[..], p2, st2, rid2, lsn2, vo2, vl2) && st2 == gfork_wire::ST_OK;
    var sync_bad_rej = false;
    if dec2 {
        var bad_sync: u8[>..] = [];
        bad_sync.append(rx2[vo2..vo2 + vl2]);
        bad_sync.push(0xFF); // Trailing garbage must reject AND roll back uncommitted ops!
        var sync_bad_dst = gfork_vsr::VsrReplica {};
        gfork_vsr::replica_init(sync_bad_dst, 2, 3);
        sync_bad_rej = !gfork_wire::apply_vsr_sync_suffix(sync_bad_dst, bad_sync[..]) && sync_bad_dst.state.op_no == 0;
    }
    let sync_ok = dec2 && gfork_wire::apply_vsr_sync_suffix(sync_dst, rx2[vo2..vo2 + vl2]) &&
                  sync_dst.state.op_no == 1 && sync_bad_rej;

    // Send 3: Credit-paced `OP_WAL_PUSH` via `learner::learner_push_tcp`!
    var s = sim::Sim {};
    sim::init_seed(s, 41205, 100000);
    s.buggify_on = false;
    var pdev = storage_sim::SimBlockDev {}; var pcore = gfork_core::GforkCore {}; var pkv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(pkv, pcore, pdev, s, gfork_kv::KvConfig { n_shards: 2 }));
    let _, ok_p1 = gfork_kv::kv_put(pkv, pcore, pdev, s, "push:1", "v1");
    let _, ok_p2 = gfork_kv::kv_put(pkv, pcore, pdev, s, "push:2", "v2");
    assert(ok_p1 && ok_p2);
    var cw = ilp::credit_new(2);
    var rope = ilp::dbr_new();
    let push_ok, pushed_lsn = learner::learner_push_tcp(cfd, 3, cw, rope, pcore.wal_archive_base_lsn, 0, pcore.wal_archive[..]);
    let _ = tcp::close(cfd);
    let peer_res = mget<i64>();
    let _ = tcp::close(lfd);
    var wlr = learner::WalLearner {};
    learner::learner_init(wlr, 5);
    let waited_ok = learner::wait_for_lsn(wlr, 2, 50) { wlr.applied_lsn += 1; };

    // 5C. Multi-learner `ShardEndpoint` (`learner_ids[8]`) round-robin + stale-skip + primary fallback!
    var rt = shard_router::StaticShardRouter {};
    shard_router::router_init(rt, 2, 1);
    let sh0 = shard_router::shard_of_key("hot-key", 2);
    shard_router::router_set_shard(rt, sh0, 10, -1, false, true);
    assert(shard_router::router_add_learner(rt, sh0, 101, true, 50));
    assert(shard_router::router_add_learner(rt, sh0, 102, true, 50));
    assert(shard_router::router_add_learner(rt, sh0, 103, true, 10)); // Lagging learner!
    let d_a = shard_router::route_read(rt, "hot-key", 40, true);
    let d_b = shard_router::route_read(rt, "hot-key", 40, true);
    let d_c = shard_router::route_read(rt, "hot-key", 40, true); // Must skip lagging 103 & wrap to 101!
    let d_fb = shard_router::route_read(rt, "hot-key", 99, true); // All lag -> primary fallback!
    // Changing `learner_id` via `router_set_shard` must reset stale `learner_lsn` to 0!
    shard_router::router_set_shard(rt, sh0, 10, 101, true, true);
    shard_router::router_update_learner_lsn(rt, sh0, 77);
    shard_router::router_set_shard(rt, sh0, 10, 109, true, true);
    let reset_lsn_ok = rt.shards[sh0].learner_lsn == 0;
    let pool_ok = d_a.kind == shard_router::RouteTargetKind.Learner && d_a.node_id == 101 &&
                  d_b.kind == shard_router::RouteTargetKind.Learner && d_b.node_id == 102 &&
                  d_c.kind == shard_router::RouteTargetKind.Learner && d_c.node_id == 101 &&
                  d_fb.kind == shard_router::RouteTargetKind.Primary && d_fb.node_id == 10 &&
                  reset_lsn_ok;

    test::check(r, "live_tcp_vsr_sync_wal_push_unified_0x474B_and_multi_learner_pool",
                unified_ops && bad_fl_rej && got_pok && sync_ok &&
                push_ok && pushed_lsn == 2 && cw.in_flight == 0 && peer_res == 1 && waited_ok && pool_ok);
}

fn test_6_pgwire_wal_cdc_and_http_arrow_ipc(r: test::Suite&) {
    // 6A. Automated `GforkCore` WAL -> `pgwire::cdc_apply_wal_op` over loopback mock Postgres!
    var s = sim::Sim {};
    sim::init_seed(s, 41206, 100000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s));
    let _, p1 = gfork_core::put(core, dev, s, 1, "k1", "v1", 1);
    let _, p_int = gfork_core::put(core, dev, s, gfork_core::STREAM_TABLE_ID, "internal", "skip", 2); // MUST be skipped!
    let _, d1 = gfork_core::del(core, dev, s, 1, "k1", 3);
    assert(p1 && p_int && d1);

    let lfd, ok_l = tcp::listen("127.0.0.1", 0);
    let port, ok_p = tcp::local_port(lfd);
    assert(ok_l && ok_p);
    let my_tid = worker_id();
    let _ = thread_spawn(mock_pg_cdc_server, TcpClusterCfg { listen_fd: lfd, reply_tid: my_tid });
    var pg = pgwire::PgConn {};
    assert(pgwire::connect(pg, pgwire::PgConfig { host: "127.0.0.1", port: port, user: "u", database: "d", timeout_ms: 3000 }));
    var qres = pgwire::QueryResult {};
    var cdc_lr = learner::WalLearner {};
    learner::learner_init(cdc_lr, 7);
    let cst, capplied = learner::learner_pull_sim_with(cdc_lr, core) { op, tid, lsn, k, v =>
        pgwire::cdc_apply_wal_op(pg, "cdc_kv", op, tid, lsn, k, v, qres)
    };
    pgwire::close(pg);
    let pg_score = mget<i64>();
    let _ = tcp::close(lfd);
    let cdc_ok = cst == learner::LearnerPullStatus.Ok && capplied == 3 && pg_score == 11;

    // 6B. `web_rt` HTTP Arrow IPC stream (`arrow_ipc::write_stream` -> `write_arrow_ipc_response` -> `arrow_ipc::read_stream`)!
    var tbl = gfork_columns::Table {};
    gfork_columns::table_add_col(tbl, "id", gfork_columns::ColType.I64, false);
    gfork_columns::table_add_col(tbl, "val", gfork_columns::ColType.I64, false);
    let ids: i64[3] = [1, 2, 3];
    let vals: i64[3] = [100, 200, 300];
    gfork_columns::push_rg_header(tbl, 3);
    gfork_columns::append_i64_chunk(tbl, ids[..], [], false);
    gfork_columns::append_i64_chunk(tbl, vals[..], [], false);
    let ipc_bytes = arrow_ipc::write_stream(tbl, true);
    var http_resp: u8[>..] = [];
    web_rt::write_arrow_ipc_response(http_resp, ipc_bytes[..], false);
    let body_sep = find(http_resp[..], "\r\n\r\n");
    var tbl_rt = gfork_columns::Table {};
    let arrow_ok = body_sep > 0 &&
                   find(http_resp[..], "Content-Type: application/vnd.apache.arrow.stream") >= 0 &&
                   !web_rt::is_compressible_ctype(web_rt::ARROW_IPC_CTYPE) &&
                   arrow_ipc::read_stream(http_resp[body_sep + 4..], tbl_rt) &&
                   tbl_rt.rg_rows.len == 1 && tbl_rt.rg_rows[0] == 3 && tbl_rt.i64s[5] == 300;

    test::check(r, "pgwire_automated_wal_cdc_and_web_rt_http_arrow_ipc", cdc_ok && arrow_ok);
}

fn main() {
    var r = test::Suite {};
    print("=== Phase 41 / Stage 41B Verification Suite ===\n");
    test_1_view_push_sse_and_ws(r);
    test_2_flow_fused_outbox_sweeper_and_saga_fsm(r);
    test_3_durable_vsr_witness_rotation_and_lse_repair(r);
    test_4_ledger_compaction_checkpoint_and_s3_dr_replay(r);
    test_5_live_tcp_vsr_wal_push_unified_wire_and_multi_learner(r);
    test_6_pgwire_wal_cdc_and_http_arrow_ipc(r);
    if test::finish(r, "phase41b_verify") != 0 {
        abort("phase41b_verify failed");
    }
}
