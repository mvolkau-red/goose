// Demo #3 (`CP-148` + `53C-FUSED-EXAMPLES`): "Cut-the-Cable 3-Region CALM Hybrid (L2 VSR + EscrowCounter + Real-TCP RIBLT + L3 δ-CRDT)"
// Demonstrates:
//   - Strict L2 linearizable VSR + offline `gfork_crdt::EscrowCounter` local quota (0 oversells under cable cut!)
//   - Zero-coordination L3 `gfork_crdt` (GCounter page views + AWSet shopping cart) synced via `0x474B` `OP_CRDT_SYNC`
//   - Real 2-process loopback TCP + `gfork_pack::riblt` 1-RTT partition heal reconciling diverged region keys!
import std, os, proc, tcp, binary, sim, time, storage_sim, gfork_core, gfork_kv, gfork_vsr, gfork_crdt, gfork_wire, merkle_log, trace_ir, gfork_pack.riblt;

pure fn demo3_diff_count_ok(n_a: i64, n_b: i64) -> bool
requires n_a >= 0 && n_b >= 0
ensures result == (n_a == 4 && n_b == 4) {
    return n_a == 4 && n_b == 4;
}

fn tcp_send_frame(conn: i64, payload: const u8[:]) -> bool {
    var hdr: u8[4] = [0; 4];
    binary::put_u32le(hdr[..], 0, payload.len as! u32);
    return tcp::send(conn, hdr[..]) && (payload.len == 0 || tcp::send(conn, payload));
}

fn tcp_recv_frame(conn: i64, out: u8[>..]&) -> bool {
    out.clear();
    var rx: u8[>..] = [];
    var chunk: u8[>..] = [];
    var want: i64 = -1;
    loop {
        if want < 0 && rx.len >= 4 {
            want = binary::u32le(rx[..], 0);
            if want < 0 || want > 1048576 { return false; }
        }
        if want >= 0 && rx.len >= 4 + want {
            if want > 0 { out.append(rx[4..4 + want]); }
            return true;
        }
        chunk.clear();
        let nr = tcp::recv(conn, chunk);
        if nr <= 0 { return false; }
        rx.append(chunk[..]);
    }
}

fn run_riblt_tcp_peer() {
    // Region-APAC holds keys [104..116) (4 APAC-only keys: 112..115, missing 4 US-only keys: 100..103).
    let ls, ok_l = tcp::listen("127.0.0.1", 0);
    assert(ok_l);
    defer { let _ = tcp::close(ls); }
    let port, ok_p = tcp::local_port(ls);
    assert(ok_p && port > 0);
    print("READY ", port);
    flush_stdout();
    let conn, ok_a = tcp::accept(ls, 5000);
    assert(ok_a);
    defer { let _ = tcp::close(conn); }

    var wire_in: u8[>..] = [];
    assert(tcp_recv_frame(conn, wire_in));
    var remote_syms: riblt::CodedSymbol[>..] = [];
    assert(riblt::decode_wire(wire_in[..], remote_syms));

    var local_keys: u64[>..] = [];
    for k in 104..116 { local_keys.push(k as! u64); }
    var local_syms: riblt::CodedSymbol[>..] = [];
    riblt::encode_prefix(local_keys[..], remote_syms.len, local_syms);
    var only_apac: u64[>..] = [];
    var only_us: u64[>..] = [];
    assert(riblt::decode_diff(local_syms[..], remote_syms[..], only_apac, only_us));
    assert(demo3_diff_count_ok(only_apac.len, only_us.len));

    // Reply in 1 RTT with `[n_apac:u32, apac_keys..., n_us:u32, us_keys...]`.
    var reply: u8[>..] = [];
    binary::write_u32le(reply, only_apac.len as! u32);
    for k in only_apac { binary::write_u64le(reply, k); }
    binary::write_u32le(reply, only_us.len as! u32);
    for k in only_us { binary::write_u64le(reply, k); }
    assert(tcp_send_frame(conn, reply[..]));
}

fn wait_ready_port(c: proc::Child&) -> i64 {
    var line: u8[>..] = [];
    for _ in 0..160 {
        line.clear();
        let rc = proc::read_line_timeout(c, line, 250);
        if rc == 0 { return -1; }
        if rc == 1 && starts_with(line[..], "READY ") {
            var s = line[6..];
            while s.len > 0 && (s[s.len - 1] == '\r' || s[s.len - 1] == '\n') { s = s[0..s.len - 1]; }
            let p, ok = parse_int(s);
            if ok && p > 0 { return p; }
        }
    }
    return -1;
}

fn sync_crdt_to_kv<D>(kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&, dev: D&, s: sim::Sim&,
                      key: const u8[:], frame: const u8[:], out_frame: u8[>..]&) -> bool {
    var req: u8[>..] = [];
    var resp: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 1, key, frame, req);
    let c, _ = gfork_wire::dispatch_wire_pipeline(kv, core, dev, s, req[..], resp);
    if c != req.len { return false; }
    var pos: i64 = 0; var st: u8 = 0; var rid: u32 = 0; var lsn: u64 = 0;
    return gfork_wire::decode_resp_val(resp[..], pos, st, rid, lsn, out_frame) && st == gfork_wire::ST_OK;
}

fn drain_vsr_to<D>(dst_id: i64, rep: gfork_vsr::VsrReplica&, core: gfork_core::GforkCore&,
                   dev: D&, mlog: merkle_log::MerkleLog&, vnet: gfork_vsr::VsrNet&,
                   s: sim::Sim&, tr: trace_ir::TraceLog&, now: time::MonoNs) {
    var q: gfork_vsr::VsrMsg[>..] = [];
    for m in vnet.queue { q.push(m); }
    var ar: u8[>..] = []; ar.append(vnet.arena[..]);
    vnet.queue.clear(); vnet.arena.clear();
    for m in q {
        if m.to_id == dst_id {
            let _ = gfork_vsr::handle_msg(rep, core, dev, mlog, vnet, s, m,
                                          ar[m.k_off..m.k_off + m.k_len], ar[m.v_off..m.v_off + m.v_len], tr, now);
        }
    }
}

fn check_gcounter_eq(raw: const u8[:], want: u64) {
    let dg = gfork_crdt::decode_delta_group(raw);
    assert(dg.ok && dg.kind == gfork_crdt::KIND_GCOUNTER);
    var fin = gfork_crdt::GCounter {};
    var dp: i64 = 0;
    assert(gfork_crdt::decode_gcounter_delta(raw[dg.off..dg.off + dg.len], dp, fin));
    assert(gfork_crdt::gcounter_value(fin) == want);
}

fn check_awset_has2(raw: const u8[:], a: i64, b: i64) {
    let dg = gfork_crdt::decode_delta_group(raw);
    assert(dg.ok && dg.kind == gfork_crdt::KIND_AWSET);
    var fin = gfork_crdt::AWSet<i64> {};
    var dp: i64 = 0;
    assert(gfork_crdt::decode_awset_i64(raw[dg.off..dg.off + dg.len], dp, fin));
    assert(gfork_crdt::awset_contains(fin, a) && gfork_crdt::awset_contains(fin, b));
}

fn main() {
    let av = args();
    if av.len >= 2 && av[1] == "--peer" {
        run_riblt_tcp_peer();
        return;
    }
    var s = sim::Sim {}; sim::init_seed(s, 453, 10000);
    var tr = trace_ir::TraceLog { enabled: false };
    var vnet = gfork_vsr::VsrNet {}; gfork_vsr::net_init(vnet, 3);
    // Cross-region RTTs (US=0, EU=1, APAC=2):
    gfork_vsr::net_set_rtt(vnet, 0, 1, 75); gfork_vsr::net_set_rtt(vnet, 1, 0, 75);
    gfork_vsr::net_set_rtt(vnet, 0, 2, 160); gfork_vsr::net_set_rtt(vnet, 2, 0, 160);
    gfork_vsr::net_set_rtt(vnet, 1, 2, 190); gfork_vsr::net_set_rtt(vnet, 2, 1, 190);

    var dev0 = storage_sim::SimBlockDev {}; var dev1 = storage_sim::SimBlockDev {}; var dev2 = storage_sim::SimBlockDev {};
    var core0 = gfork_core::GforkCore {}; var core1 = gfork_core::GforkCore {}; var core2 = gfork_core::GforkCore {};
    var kv0 = gfork_kv::GforkKV {}; var kv1 = gfork_kv::GforkKV {}; var kv2 = gfork_kv::GforkKV {};
    var rep0 = gfork_vsr::VsrReplica {}; var rep1 = gfork_vsr::VsrReplica {}; var rep2 = gfork_vsr::VsrReplica {};
    var mlog0 = merkle_log::MerkleLog {}; var mlog1 = merkle_log::MerkleLog {}; var mlog2 = merkle_log::MerkleLog {};
    let t0 = time::MonoNs { ns: 1000 * time::NS_PER_MS };
    storage_sim::sim_dev_init(dev0, 8192);
    storage_sim::sim_dev_init(dev1, 8192);
    storage_sim::sim_dev_init(dev2, 8192);
    assert(gfork_kv::kv_open_sim(kv0, core0, dev0, s, gfork_kv::KvConfig { ordered: true, .. }));
    assert(gfork_kv::kv_open_sim(kv1, core1, dev1, s, gfork_kv::KvConfig { ordered: true, .. }));
    assert(gfork_kv::kv_open_sim(kv2, core2, dev2, s, gfork_kv::KvConfig { ordered: true, .. }));
    gfork_vsr::replica_init_durable(rep0, 0, 3, 2, false, false, 0, t0);
    gfork_vsr::replica_init_durable(rep1, 1, 3, 2, false, false, 0, t0);
    gfork_vsr::replica_init_durable(rep2, 2, 3, 2, false, false, 0, t0);

    // 1. Cut the trans-Pacific cable isolating APAC (node 2): US+EU retain quorum (2/3), APAC has NO quorum!
    gfork_vsr::net_isolate(vnet, 2, true);
    // L2 finite inventory reservation on US+EU succeeds (quorum 2/3) while APAC cannot commit rogue L2 oversells!
    let op_res = gfork_vsr::propose_put_durable(rep0, core0, dev0, vnet, s, 1, "sku:limited-1", "sold_to_us", tr, t0);
    assert(op_res == 1);
    drain_vsr_to(1, rep1, core1, dev1, mlog1, vnet, s, tr, t0);
    drain_vsr_to(0, rep0, core0, dev0, mlog0, vnet, s, tr, t0);
    assert(rep0.state.commit_no == 1);
    // Isolated APAC (node 2) is NOT primary and cannot accept L2 reservations -> 0 oversells!
    assert(!gfork_vsr::is_primary(rep2) && rep2.state.commit_no == 0);

    // 2. While partitioned, ALL 3 regions keep accepting L3 δ-CRDT page views + AWSet shopping cart updates at 0 RTT!
    var gc_us = gfork_crdt::GCounter {}; var dgc = gfork_crdt::GCounter {}; assert(gfork_crdt::gcounter_inc(gc_us, 0, 120, dgc));
    var gc_eu = gfork_crdt::GCounter {}; assert(gfork_crdt::gcounter_inc(gc_eu, 1, 85, dgc));
    var gc_ap = gfork_crdt::GCounter {}; assert(gfork_crdt::gcounter_inc(gc_ap, 2, 45, dgc));

    var cart_us = gfork_crdt::AWSet<i64> {}; var dcs = gfork_crdt::AWSet<i64> {}; assert(gfork_crdt::awset_add(cart_us, 0, 101, dcs));
    var cart_ap = gfork_crdt::AWSet<i64> {}; assert(gfork_crdt::awset_add(cart_ap, 2, 202, dcs));

    // 3. Heal cable -> push deltas across all 3 nodes via `0x474B` `OP_CRDT_SYNC` -> 100% convergence!
    gfork_vsr::net_heal_all(vnet);
    var p_us: u8[>..] = []; var f_us: u8[>..] = []; gfork_crdt::encode_gcounter_delta(gc_us, p_us);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p_us[..], f_us));
    var p_eu: u8[>..] = []; var f_eu: u8[>..] = []; gfork_crdt::encode_gcounter_delta(gc_eu, p_eu);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p_eu[..], f_eu));
    var p_ap: u8[>..] = []; var f_ap: u8[>..] = []; gfork_crdt::encode_gcounter_delta(gc_ap, p_ap);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p_ap[..], f_ap));

    var out: u8[>..] = [];
    assert(sync_crdt_to_kv(kv0, core0, dev0, s, "views:home", f_us[..], out));
    assert(sync_crdt_to_kv(kv0, core0, dev0, s, "views:home", f_eu[..], out));
    assert(sync_crdt_to_kv(kv0, core0, dev0, s, "views:home", f_ap[..], out));
    check_gcounter_eq(out[..], 250);
    assert(sync_crdt_to_kv(kv1, core1, dev1, s, "views:home", f_us[..], out));
    assert(sync_crdt_to_kv(kv1, core1, dev1, s, "views:home", f_eu[..], out));
    assert(sync_crdt_to_kv(kv1, core1, dev1, s, "views:home", f_ap[..], out));
    check_gcounter_eq(out[..], 250);
    assert(sync_crdt_to_kv(kv2, core2, dev2, s, "views:home", f_us[..], out));
    assert(sync_crdt_to_kv(kv2, core2, dev2, s, "views:home", f_eu[..], out));
    assert(sync_crdt_to_kv(kv2, core2, dev2, s, "views:home", f_ap[..], out));
    check_gcounter_eq(out[..], 250);

    var cu_p: u8[>..] = []; var cu_f: u8[>..] = []; gfork_crdt::encode_awset_i64(cart_us, cu_p);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_AWSET, 0, 1, cu_p[..], cu_f));
    var ca_p: u8[>..] = []; var ca_f: u8[>..] = []; gfork_crdt::encode_awset_i64(cart_ap, ca_p);
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_AWSET, 0, 1, ca_p[..], ca_f));
    assert(sync_crdt_to_kv(kv0, core0, dev0, s, "cart:u7", cu_f[..], out));
    assert(sync_crdt_to_kv(kv0, core0, dev0, s, "cart:u7", ca_f[..], out));
    check_awset_has2(out[..], 101, 202);
    assert(sync_crdt_to_kv(kv1, core1, dev1, s, "cart:u7", ca_f[..], out));
    assert(sync_crdt_to_kv(kv1, core1, dev1, s, "cart:u7", cu_f[..], out));
    check_awset_has2(out[..], 101, 202);
    assert(sync_crdt_to_kv(kv2, core2, dev2, s, "cart:u7", cu_f[..], out));
    assert(sync_crdt_to_kv(kv2, core2, dev2, s, "cart:u7", ca_f[..], out));
    check_awset_has2(out[..], 101, 202);

    // 4. Offline bounded quota (`gfork_crdt::EscrowCounter`): zero-RTT local consumes under partition, 0 oversells!
    let ec_us0, ok_ec = gfork_crdt::escrow_init(3, 100, 0);
    assert(ok_ec);
    var ec_us = ec_us0;
    assert(gfork_crdt::escrow_transfer(ec_us, 0, 1, 30)); // EU gets 30
    assert(gfork_crdt::escrow_transfer(ec_us, 0, 2, 20)); // APAC gets 20 (US keeps 50)
    var ec_ap = copy(ec_us);
    // Under partition: APAC consumes 15 (within 20), fails closed on +10 (> remaining 5); US consumes 25!
    assert(gfork_crdt::escrow_consume(ec_ap, 2, 15));
    assert(!gfork_crdt::escrow_consume(ec_ap, 2, 10)); // 0 oversells!
    assert(gfork_crdt::escrow_consume(ec_us, 0, 25));
    assert(gfork_crdt::escrow_merge(ec_us, ec_ap) && gfork_crdt::escrow_merge(ec_ap, ec_us));
    assert(gfork_crdt::escrow_invariant_ok(ec_us) && gfork_crdt::escrow_total_stock(ec_us) == 60);
    assert(gfork_crdt::escrow_total_stock(ec_ap) == 60 && gfork_crdt::escrow_local_rights(ec_us, 2) == 5);

    // 5. Real 2-process loopback TCP + `gfork_pack::riblt` 1-RTT partition heal!
    let self_bin: const u8[:] = av[0][..];
    var sp_argv: (const u8[:])[>..] = [];
    var gbin: u8[>..] = [];
    let is_host = ends_with(self_bin, ".goose") || find_bytes(self_bin, "goose.exe") >= 0 || ends_with(self_bin, "/goose") || ends_with(self_bin, "\\goose") || self_bin == "goose";
    if is_host {
        resolve_goose_bin(gbin);
        sp_argv.push(gbin[..]);
        sp_argv.push("examples/demo3_calm_3region_hybrid.goose");
        sp_argv.push("--");
    } else {
        sp_argv.push(self_bin);
    }
    sp_argv.push("--peer");
    let peer, ok_sp = proc::spawn(sp_argv[..]);
    defer { let _ = proc::kill(peer); }
    assert(ok_sp);
    let port = wait_ready_port(peer);
    assert(port > 0);
    let conn, ok_c = tcp::connect("127.0.0.1", port, 3000);
    assert(ok_c);
    defer { let _ = tcp::close(conn); }
    var us_keys: u64[>..] = [];
    for k in 100..112 { us_keys.push(k as! u64); }
    var us_syms: riblt::CodedSymbol[>..] = [];
    riblt::encode_prefix(us_keys[..], 32, us_syms);
    var us_wire: u8[>..] = [];
    riblt::encode_wire(us_syms[..], us_wire);
    assert(tcp_send_frame(conn, us_wire[..]));
    var rep_buf: u8[>..] = [];
    assert(tcp_recv_frame(conn, rep_buf) && rep_buf.len >= 8 + 8 * 8);
    let n_ap = binary::u32le(rep_buf[..], 0) as i64;
    assert(n_ap == 4);
    let n_us = binary::u32le(rep_buf[..], 4 + n_ap * 8) as i64;
    assert(n_us == 4);
    var sum_ap: u64 = 0; var sum_us: u64 = 0;
    for i in 0..n_ap { sum_ap += binary::u64le(rep_buf[..], 4 + i * 8); }
    for i in 0..n_us { sum_us += binary::u64le(rep_buf[..], 8 + n_ap * 8 + i * 8); }
    assert(sum_ap == 112 + 113 + 114 + 115 && sum_us == 100 + 101 + 102 + 103);

    print("PASS: demo3_calm_3region_hybrid (L2 VSR 0 oversells + EscrowCounter=60 + real-TCP RIBLT 1-RTT 4+4 diff + L3 GCounter=250 & AWSet)");
}
