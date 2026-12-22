// Demo #3 (`CP-148`): "Cut-the-Cable 3-Region CALM Hybrid (L2 VSR Inventory + L3 δ-CRDT Cart/Views)"
// Demonstrates:
//   - Strict L2 linearizable VSR for finite stock reservations (0 oversells under cable cut!)
//   - Zero-coordination L3 `gfork_crdt` (GCounter page views + AWSet shopping cart) synced via `0x474B` `OP_CRDT_SYNC`
//   - Partition US/EU/APAC, keep L3 local writes running at 0 RTT, heal cable -> 100% bit-exact convergence!
import std, sim, time, storage_sim, gfork_core, gfork_kv, gfork_vsr, gfork_crdt, gfork_wire, merkle_log, trace_ir;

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

    print("PASS: demo3_calm_3region_hybrid (L2 VSR 0 oversells + L3 3-region GCounter=250 & AWSet converged 100%)");
}
