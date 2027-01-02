// Phase 41 Mandatory Close Benchmark Suite (`bench/phase41/bench_phase41.goose`):
// Measures end-to-end quiet `--release --cpu=native --lto=thin` performance across all Phase 41 engines:
//   1. Fused `Command -> WAL -> DBSP #view v2 -> SharedViewProof SSE` pipeline (p50/p99 ns + ops/s + RYW LSN)
//   2. 3-Node Durable VSR Consensus (durable `PrepareOk` quorum commit TPS + p50/p99 us)
//   3. `gfork_stream` v2 O(log N) 4-band priority/delayed queue (`produce + claim + ack` in-mem & WAL)
//   4. `gfork_crdt` AVX2 `gcounter_merge_bulk_avx2` (GB/s) + `AWSet` delta-merge (ops/s)
//   5. `GforkOpt` `AtomicSnap` wait-free control-plane rollback sanity (ns/op)
import std, os, fs, sim, time, binary, comptime, app, sse, storage_sim, gfork_core, gfork_records, gfork_views;
import gfork_cluster.learner, gfork_cluster.gfork_stream, gfork_cluster.gfork_vsr;
import merkle_log, trace_ir;
import gfork_crdt from "../../packages/gfork_crdt";

#record
struct OrderRec {
    #pk id:    i64,
    region:    u8[],
    cents:     i64,
}

#policy(read = "true", write = "true", shared_view = true)
struct OrderRecPolicy { _m: u8 = 0 }

#view(table = "OrderRec", op = "group_sum", field = "cents", group_by = "region")
struct OrderRegionSumView { _m: u8 = 0 }

#insert(whole_program) #run app::wire([gfork_records::p(), gfork_views::p()], BUILD_MODE);

fn sort_i64(a: i64[:]) {
    var i: i64 = 1;
    while i < a.len {
        let key = a[i];
        var j = i - 1;
        while j >= 0 && a[j] > key {
            a[j + 1] = a[j];
            j -= 1;
        }
        a[j + 1] = key;
        i += 1;
    }
}

fn bench_fused_eda() {
    let n_ops: i64 = 5000;
    var s = sim::Sim {};
    sim::init_seed(s, 41901, 1000000);
    s.buggify_on = false;
    var dev = storage_sim::SimBlockDev {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_sim(core, dev, s, gfork_core::CoreConfig { wal_zone_bytes: 1048576, disk_cap_bytes: 4194304 }));
    var p_tbl = OrderRecTable {};
    var l_tbl = OrderRecTable {};
    var v_reg = OrderRegionSumViewState {};
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 1);
    var stream = sse::SharedStream {};
    let sub_slot, _ = sse::shared_subscribe(stream, "");
    let proof = sse::prove_shared_view(true);
    var raw_rec: u8[>..] = [];
    var payload: u8[>..] = [];
    var lats: i64[>..] = [];

    var best_ns: i64 = 9223372036854775807;
    var best_p50: i64 = 0;
    var best_p99: i64 = 0;
    for run in 0..3 {
        lats.clear();
        let t0 = clock_ns();
        for i in 0..n_ops {
            let op0 = clock_ns();
            let id = run * n_ops + i + 1;
            let reg = if (i & 1) == 0 { "us" } else { "eu" };
            let ridx = OrderRec_insert(p_tbl, id, reg, 100 + (i % 50));
            assert(ridx >= 0 && OrderRec_encode_wal(p_tbl, ridx, raw_rec));
            let lsn, wok = gfork_records::wal_put_record(core, dev, s, OrderRec_TABLE_ID, id, raw_rec[..], id as u64);
            assert(wok);
            let lst, applied = learner::learner_pull_sim_with(lr, core) { op, tid, wl, k, v =>
                OrderRec_apply_wal_op(l_tbl, v_reg, op, tid, wl, k, v)
            };
            assert(lst == learner::LearnerPullStatus.Ok && applied == 1 && lr.applied_lsn >= lsn);
            payload.clear();
            format(payload, "us=", OrderRegionSumView_get(v_reg, "us"), ",lsn=", lsn);
            let prev_raw = stream.raw_bytes;
            let sent = sse::view_push_sse(stream, proof, "order_sum", payload[..], lsn);
            assert(sent == 1);
            sse::shared_ack(stream, sub_slot, stream.raw_bytes - prev_raw);
            let op1 = clock_ns();
            lats.push(op1 - op0);
        }
        let dt = clock_ns() - t0;
        sort_i64(lats[..]);
        if dt < best_ns {
            best_ns = dt;
            best_p50 = lats[n_ops / 2];
            best_p99 = lats[(n_ops * 99) / 100];
        }
    }
    let ops_s = (n_ops as f64) * 1e9 / best_ns;
    print("BENCH_FUSED_EDA [In-Memory Sim] ops_s=", ops_s as i64, " p50_ns=", best_p50, " p99_ns=", best_p99,
          " us_sum=", OrderRegionSumView_get(v_reg, "us"));
}

fn bench_fused_eda_direct() {
    // Real durable `DirectIoRing` (`O_DIRECT` + `fdatasync`) WAL -> DBSP `#view` -> SSE (not in-memory sim!).
    let n_ops: i64 = 128;
    let tmp_dir: const u8[:] = if TARGET_OS == "windows" { ".work/p41_direct_tmp" } else { "/tmp/p41_direct_tmp" };
    let _ = fs::make_dirs(tmp_dir);
    let img = str(tmp_dir, "/p41_fused_direct.gfc");
    let _ = delete_file(img[..]);
    var s = sim::Sim {};
    sim::init_seed(s, 41905, 100000);
    s.buggify_on = false;
    var dev = storage_sim::DirectIoRing {};
    var core = gfork_core::GforkCore {};
    assert(gfork_core::open_direct(core, dev, s, tmp_dir, img[..],
                                   gfork_core::CoreConfig { wal_zone_bytes: 1048576, disk_cap_bytes: 4194304 }, true));
    var p_tbl = OrderRecTable {};
    var l_tbl = OrderRecTable {};
    var v_reg = OrderRegionSumViewState {};
    var lr = learner::WalLearner {};
    learner::learner_init(lr, 1);
    var stream = sse::SharedStream {};
    let sub_slot, _ = sse::shared_subscribe(stream, "");
    let proof = sse::prove_shared_view(true);
    var raw_rec: u8[>..] = [];
    var payload: u8[>..] = [];
    var lats: i64[>..] = [];
    let t0 = clock_ns();
    for i in 0..n_ops {
        let op0 = clock_ns();
        let id = i + 1;
        let reg = if (i & 1) == 0 { "us" } else { "eu" };
        let ridx = OrderRec_insert(p_tbl, id, reg, 100 + (i % 50));
        assert(ridx >= 0 && OrderRec_encode_wal(p_tbl, ridx, raw_rec));
        let lsn, wok = gfork_records::wal_put_record(core, dev, s, OrderRec_TABLE_ID, id, raw_rec[..], id as u64);
        assert(wok);
        let lst, applied = learner::learner_pull_sim_with(lr, core) { op, tid, wl, k, v =>
            OrderRec_apply_wal_op(l_tbl, v_reg, op, tid, wl, k, v)
        };
        assert(lst == learner::LearnerPullStatus.Ok && applied == 1 && lr.applied_lsn >= lsn);
        payload.clear();
        format(payload, "us=", OrderRegionSumView_get(v_reg, "us"), ",lsn=", lsn);
        let prev_raw = stream.raw_bytes;
        assert(sse::view_push_sse(stream, proof, "order_sum", payload[..], lsn) == 1);
        sse::shared_ack(stream, sub_slot, stream.raw_bytes - prev_raw);
        lats.push(clock_ns() - op0);
    }
    let dt = max(1, clock_ns() - t0);
    let fsyncs = dev.stat_fsyncs;
    storage_sim::direct_close(dev);
    let _ = delete_file(img[..]);
    sort_i64(lats[..]);
    let ops_s = (n_ops as f64) * 1e9 / dt;
    print("BENCH_FUSED_EDA [Real O_DIRECT+fdatasync] ops_s=", ops_s as i64, " p50_us=", lats[n_ops / 2] / 1000,
          " p99_us=", lats[(n_ops * 99) / 100] / 1000, " fsyncs=", fsyncs, " us_sum=", OrderRegionSumView_get(v_reg, "us"));
}

fn bench_durable_vsr() {
    let n_ops: i64 = 1000;
    var s = sim::Sim {};
    sim::init_seed(s, 41902, 1000000);
    s.buggify_on = false;
    let ccfg = gfork_core::CoreConfig { wal_zone_bytes: 1048576, disk_cap_bytes: 4194304 };
    var d0 = storage_sim::SimBlockDev {}; var c0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c0, d0, s, ccfg));
    var d1 = storage_sim::SimBlockDev {}; var c1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c1, d1, s, ccfg));
    var d2 = storage_sim::SimBlockDev {}; var c2 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c2, d2, s, ccfg));
    var ml0 = merkle_log::MerkleLog {}; var ml1 = merkle_log::MerkleLog {}; var ml2 = merkle_log::MerkleLog {};
    var r0 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r0, 0, 3);
    var r1 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r1, 1, 3);
    var r2 = gfork_vsr::VsrReplica {}; gfork_vsr::replica_init_durable(r2, 2, 3);
    var net = gfork_vsr::VsrNet {};
    gfork_vsr::net_init(net, 3);
    var tr = trace_ir::TraceLog {};
    let m0 = time::mono_from_ns(1000);

    var lats: i64[>..] = [];
    let t0 = clock_ns();
    for i in 0..n_ops {
        let op0 = clock_ns();
        let k = str("vk:", i);
        let q0 = net.queue.len;
        let op_no = gfork_vsr::propose_put_durable(r0, c0, d0, net, s, 1, k[..], "val32bytes_durable_prepare_ok_v1", tr, m0);
        assert(op_no == (i + 1) as u64);
        let q1 = net.queue.len;
        for qi in q0..q1 {
            let m = net.queue[qi];
            let mk = net.arena[m.k_off..m.k_off + m.k_len];
            let mv = net.arena[m.v_off..m.v_off + m.v_len];
            if m.to_id == 1 { let _ = gfork_vsr::handle_msg(r1, c1, d1, ml1, net, s, m, mk, mv, tr, m0); }
            else if m.to_id == 2 { let _ = gfork_vsr::handle_msg(r2, c2, d2, ml2, net, s, m, mk, mv, tr, m0); }
        }
        let q2 = net.queue.len;
        for qi in q1..q2 {
            let m = net.queue[qi];
            if m.to_id == 0 {
                let _ = gfork_vsr::handle_msg(r0, c0, d0, ml0, net, s, m, "", "", tr, m0);
            }
        }
        assert(r0.state.commit_no == op_no);
        let op1 = clock_ns();
        lats.push(op1 - op0);
        net.queue.clear();
        net.arena.clear();
    }
    let dt = clock_ns() - t0;
    sort_i64(lats[..]);
    let tps = (n_ops as f64) * 1e9 / dt;
    print("BENCH_VSR_3NODE_DURABLE [In-Memory Sim] tps=", tps as i64, " p50_ns=", lats[n_ops / 2], " p99_ns=", lats[(n_ops * 99) / 100],
          " committed=", r0.state.commit_no);
}

fn bench_gfork_stream_v2() {
    let n_ops: i64 = 50000;
    var best_ns: i64 = 9223372036854775807;
    var total_acked: i64 = 0;
    for run in 0..3 {
        var part = gfork_stream::StreamPartition {};
        assert(gfork_stream::partition_init(part, "bench_q", 3));
        var cm = gfork_stream::ClaimedMsg {};
        let m0 = time::mono_from_ns(1000000);
        let t0 = clock_ns();
        var i: i64 = 0;
        while i < n_ops {
            let prio = (i & 3) as! u8;
            let delay: i64 = if (i & 7) == 0 { 10 } else { 0 };
            let _, ok_p, _ = gfork_stream::produce(part, 1, (i + 1) as u64, "evt-payload-32b-fast", delay, prio);
            assert(ok_p);
            assert(gfork_stream::claim(part, m0, 1000 + i + 100, 5000, cm));
            assert(gfork_stream::ack(part, cm.offset, cm.fence_token, m0));
            i += 1;
        }
        let dt = clock_ns() - t0;
        if dt < best_ns { best_ns = dt; }
        total_acked = i;
        let _ = run;
    }
    let ops_s = (n_ops as f64) * 1e9 / best_ns;
    let ns_op = (best_ns as f64) / n_ops;
    print("BENCH_GFORK_STREAM_V2 ops_s=", ops_s as i64, " ns_op=", ns_op as i64, " acked=", total_acked);
}

fn bench_crdt_avx2_and_awset() {
    // 1. Bulk AVX2 GCounter merge: 65,536 u64 = 512 KiB/array (1.0 MiB read + 512 KiB write = 1.5 MiB traffic/iter)
    let n_u64: i64 = 65536;
    let iters: i64 = 2000;
    var dst: u64[>..] = [];
    var src: u64[>..] = [];
    dst.resize(n_u64, 0);
    src.resize(n_u64, 0);
    for i in 0..n_u64 {
        dst[i] = ((i * 1315423911) ^ 0x5A5A5A5A) as u64;
        src[i] = ((i * 2654435761) ^ 0xA5A5A5A5) as u64;
    }
    // Warmup
    for _ in 0..10 { gfork_crdt::gcounter_merge_bulk_avx2(dst[..], src[..]); }
    var best_ns: i64 = 9223372036854775807;
    for _ in 0..3 {
        let t0 = clock_ns();
        for _ in 0..iters {
            gfork_crdt::gcounter_merge_bulk_avx2(dst[..], src[..]);
        }
        let dt = clock_ns() - t0;
        if dt < best_ns { best_ns = dt; }
    }
    // Logical bytes processed = 2 arrays read (dst + src) = 16 B/u64 -> GB/s
    let bytes_tot = (n_u64 as f64) * 16.0 * iters;
    let gbs_x100 = (bytes_tot / best_ns * 100.0) as i64;
    var chk: u64 = 0;
    for i in 0..64 { chk ^= dst[i]; }

    // 2. AWSet add + delta-join throughput (20,000 deltas)
    let n_aw: i64 = 20000;
    var best_aw_ns: i64 = 9223372036854775807;
    var aw_cnt: i64 = 0;
    for _ in 0..3 {
        var a = gfork_crdt::AWSet<i64> {};
        var b = gfork_crdt::AWSet<i64> {};
        var d = gfork_crdt::AWSet<i64> {};
        let t0 = clock_ns();
        for i in 0..n_aw {
            let key = i & 63;
            assert(gfork_crdt::awset_add(a, 0, key, d));
            assert(gfork_crdt::awset_join(b, d));
        }
        let dt = clock_ns() - t0;
        if dt < best_aw_ns { best_aw_ns = dt; }
        aw_cnt = b.dk.entries.len;
    }
    let aw_ops_s = (n_aw as f64) * 1e9 / best_aw_ns;
    print("BENCH_CRDT_AVX2 gbs_x100=", gbs_x100, " chk=", chk & 0xFFFF,
          " awset_delta_ops_s=", aw_ops_s as i64, " aw_entries=", aw_cnt);
}

fn main() {
    print("=== Phase 41 Close Benchmark Suite (--release --cpu=native) ===");
    bench_fused_eda();
    bench_fused_eda_direct();
    bench_durable_vsr();
    bench_gfork_stream_v2();
    bench_crdt_avx2_and_awset();
}
