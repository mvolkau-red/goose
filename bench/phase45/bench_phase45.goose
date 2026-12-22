// Phase 45 Quiet Benchmark Suite (`bench/phase45/bench_phase45.goose`):
//   1. 45A `ilp::ActivePairArena` (65,536 pairs): 1T CPU vs 12T `par for` vs live GPU (`gpu::open_best()`)
//   2. 45A `egraph` dirty-worklist + `saturate_step_par` (`PROVE=false` 0-tax vs `PROVE=true` `ProofForest`)
//   3. 45B `HttpConnPool` keep-alive vs fresh `Connection: close` (200 loopback GETs) + `s3::get_ranges_par` (16x16KiB)
//   4. 45B `0x474B` Wire `OP_CRDT_SYNC` + Stateless `NatsRelay` & `MqttRelay` WAL-backed throughput
import std, sim, time, binary, csr, tcp, http_client, s3, ilp, egraph, gpu, gpu_hybrid;
import storage_sim, gfork_core, gfork_kv, gfork_crdt;
import gfork_cluster.gfork_wire, gfork_cluster.gfork_stream;
import lakehouse_relays from "../../packages/gfork_bridge";

pure fn med3(a: i64, b: i64, c: i64) -> i64 {
    if a <= b {
        if b <= c { return b; }
        return if a <= c { c } else { a };
    }
    if a <= c { return a; }
    return if b <= c { c } else { b };
}

fn bench_1_active_pair_arena() {
    let n: i64 = 65536;
    let tags: u8[5] = [ilp::NET_ADD, ilp::NET_MUL, ilp::NET_DUP, ilp::NET_ERA, ilp::NET_NUM];
    var lt: u32[>..] = []; lt.resize(n, 0);
    var lv: u32[>..] = []; lv.resize(n, 0);
    var rt: u32[>..] = []; rt.resize(n, 0);
    var rv: u32[>..] = []; rv.resize(n, 0);
    for i in 0..n {
        lt[i] = tags[i % 5];
        lv[i] = ((i * 17 + 3) & 0xFFFF) as! u32;
        rt[i] = ilp::NET_NUM;
        rv[i] = ((i * 31 + 7) & 0xFFFF) as! u32;
    }

    var t1_ns: i64[3] = [0; 3];
    var tp_ns: i64[3] = [0; 3];
    var tg_ns: i64[3] = [0; 3];
    var res1: ilp::NetStepOut[>..] = [];
    var resp: ilp::NetStepOut[>..] = [];
    var gt: u32[>..] = [];
    var gv: u32[>..] = [];

    let ctx, ok_c = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_c);

    for run in 0..4 {
        var a1 = ilp::ActivePairArena {};
        var a2 = ilp::ActivePairArena {};
        for i in 0..n {
            let l1 = ilp::net_add_node(a1, lt[i] as! u8, lv[i]);
            let r1 = ilp::net_add_node(a1, rt[i] as! u8, rv[i]);
            ilp::net_push_redex(a1, l1, r1);
            let l2 = ilp::net_add_node(a2, lt[i] as! u8, lv[i]);
            let r2 = ilp::net_add_node(a2, rt[i] as! u8, rv[i]);
            ilp::net_push_redex(a2, l2, r2);
        }
        let s1 = clock_ns();
        let c1 = ilp::active_pair_reduce_wave_1t(a1, res1);
        let e1 = clock_ns() - s1;
        assert(c1 == n);

        let sp = clock_ns();
        let cp = ilp::active_pair_reduce_wave_par(a2, resp);
        let ep = clock_ns() - sp;
        assert(cp == n);

        let sg = clock_ns();
        assert(gpu_hybrid::gpu_active_pair_reduce_wave(ctx, lt[..], lv[..], rt[..], rv[..], gt, gv));
        let eg = clock_ns() - sg;

        if run == 0 {
            for i in 0..n {
                assert(res1[i].tag == resp[i].tag && res1[i].val == resp[i].val);
                assert(gt[i] == res1[i].tag && gv[i] == res1[i].val);
            }
        } else {
            t1_ns[run - 1] = e1;
            tp_ns[run - 1] = ep;
            tg_ns[run - 1] = eg;
        }
    }
    let m1 = med3(t1_ns[0], t1_ns[1], t1_ns[2]);
    let mp = med3(tp_ns[0], tp_ns[1], tp_ns[2]);
    let mg = med3(tg_ns[0], tg_ns[1], tg_ns[2]);
    print("BENCH_45A_ACTIVE_PAIR_64K: 1T_us=", m1 / 1000, " par_us=", mp / 1000,
          " gpu_e2e_us=", mg / 1000,
          " 1T_Mpairs_s=", (n * 1000) / max(1, m1),
          " par_Mpairs_s=", (n * 1000) / max(1, mp),
          " gpu_Mpairs_s=", (n * 1000) / max(1, mg));
}

fn build_egraph_bench(g: egraph::EGraph&, n_exprs: i64) -> u32 {
    var last: u32 = 0;
    let c0 = egraph::add_const(g, 0);
    let c1 = egraph::add_const(g, 1);
    let c8 = egraph::add_const(g, 8);
    for s in 0..n_exprs {
        let x = egraph::add_var(g, 1 + s * 2);
        let y = egraph::add_var(g, 2 + s * 2);
        let m = s % 4;
        if m == 0 {
            let a = egraph::add_bin(g, egraph::OP_ADD, x, c0);
            let b = egraph::add_bin(g, egraph::OP_MUL, a, c8);
            let d = egraph::add_bin(g, egraph::OP_MUL, y, c0);
            last = egraph::add_bin(g, egraph::OP_ADD, b, d);
        } else if m == 1 {
            let a = egraph::add_bin(g, egraph::OP_XOR, x, x);
            let b = egraph::add_bin(g, egraph::OP_MUL, y, c1);
            let d = egraph::add_bin(g, egraph::OP_SHL, b, c0);
            last = egraph::add_bin(g, egraph::OP_OR, a, d);
        } else if m == 2 {
            let eq = egraph::add_bin(g, egraph::OP_EQ, x, c1);
            let sc = egraph::add_scan(g, 1 + s);
            last = egraph::add(g, egraph::ENode { op: egraph::OP_FILTER, a: eq, b: sc, imm: 1 + s });
        } else {
            let sc = egraph::add_scan(g, 100 + s);
            let pr = egraph::add_project(g, sc, 3);
            let ag = egraph::add_agg(g, pr, 1);
            last = egraph::add_delta(g, ag, 1);
        }
    }
    return last;
}

fn bench_2_egraph_par_and_proof() {
    let n_exprs: i64 = 128; // ~512 initial nodes
    let iters: i64 = 5;
    var t1_ns: i64[3] = [0; 3];
    var tp_ns: i64[3] = [0; 3];
    var tf_ns: i64[3] = [0; 3];

    for run in 0..4 {
        let s1 = clock_ns();
        var sum1: i64 = 0;
        for _ in 0..iters {
            var g1 = egraph::EGraph {};
            let r1 = build_egraph_bench(g1, n_exprs);
            var sc1 = egraph::BackoffScheduler {}; egraph::sched_init(sc1);
            for _ in 0..4 { let _ = egraph::saturate_step_with(g1, sc1); }
            let _, c1 = egraph::extract_best(g1, r1);
            sum1 += c1;
        }
        let e1 = (clock_ns() - s1) / iters;

        let sp = clock_ns();
        var sump: i64 = 0;
        for _ in 0..iters {
            var gp = egraph::EGraph {};
            let rp = build_egraph_bench(gp, n_exprs);
            var scp = egraph::BackoffScheduler {}; egraph::sched_init(scp);
            for _ in 0..4 { let _ = egraph::saturate_step_par(gp, scp); }
            let _, cp = egraph::extract_best(gp, rp);
            sump += cp;
        }
        let ep = (clock_ns() - sp) / iters;

        let sf = clock_ns();
        var sumf: i64 = 0;
        for _ in 0..iters {
            var gf = egraph::EGraph {};
            let rf = build_egraph_bench(gf, n_exprs);
            var scf = egraph::BackoffScheduler {}; egraph::sched_init(scf);
            var pf = egraph::ProofForest { enabled: true };
            for _ in 0..4 { let _ = egraph::saturate_step_par_proved<true>(gf, scf, pf); }
            let _, cf = egraph::extract_best(gf, rf);
            sumf += cf;
        }
        let ef = (clock_ns() - sf) / iters;

        assert(sum1 == sump && sump == sumf);
        if run > 0 {
            t1_ns[run - 1] = e1;
            tp_ns[run - 1] = ep;
            tf_ns[run - 1] = ef;
        }
    }
    let m1 = med3(t1_ns[0], t1_ns[1], t1_ns[2]);
    let mp = med3(tp_ns[0], tp_ns[1], tp_ns[2]);
    let mf = med3(tf_ns[0], tf_ns[1], tf_ns[2]);
    print("BENCH_45A_EGRAPH_128E: 1T_us=", m1 / 1000, " par_us=", mp / 1000, " proved_us=", mf / 1000);
}

thread_fn bench_http_conn(cfd: i64) {
    var payload: u8[>..] = [];
    payload.resize(262144, 0x41);
    for i in 0..payload.len { payload[i] = ((i * 7 + 13) & 0x7F) as! u8; }
    loop {
        var rx: u8[>..] = [];
        let n = tcp::recv(cfd, rx, 2000);
        if n <= 0 { break; }
        let want_close = find(rx[..], "Connection: close") >= 0;
        let rp = find(rx[..], "Range: bytes=");
        var resp: u8[>..] = [];
        if rp >= 0 {
            var p = rp + 13;
            var lo: i64 = 0; var hi: i64 = 0;
            while p < rx.len && rx[p] >= '0' && rx[p] <= '9' { lo = lo * 10 + (rx[p] - '0'); p += 1; }
            if p < rx.len && rx[p] == '-' { p += 1; }
            while p < rx.len && rx[p] >= '0' && rx[p] <= '9' { hi = hi * 10 + (rx[p] - '0'); p += 1; }
            let slen = hi - lo + 1;
            let conn_h: const u8[:] = if want_close { "close" } else { "keep-alive" };
            format(resp, "HTTP/1.1 206 Partial Content\r\nContent-Length: ", slen,
                   "\r\nConnection: ", conn_h, "\r\n\r\n");
            resp.append(payload[lo..hi + 1]);
        } else {
            let conn_h: const u8[:] = if want_close { "close" } else { "keep-alive" };
            format(resp, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: ", conn_h, "\r\n\r\n0123456789abcdef");
        }
        if !tcp::send(cfd, resp[..], 2000) { break; }
        if want_close { break; }
    }
    let _ = tcp::close(cfd);
}

thread_fn bench_http_server(lfd: i64, stop_reqs: i64) {
    var served: i64 = 0;
    while served < stop_reqs {
        let cfd, ok_a = tcp::accept(lfd, 3000);
        if !ok_a { break; }
        loop {
            var rx: u8[>..] = [];
            let n = tcp::recv(cfd, rx, 2000);
            if n <= 0 { break; }
            served += 1;
            let want_close = find(rx[..], "Connection: close") >= 0;
            let conn_h: const u8[:] = if want_close { "close" } else { "keep-alive" };
            var resp: u8[>..] = [];
            format(resp, "HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: ", conn_h, "\r\n\r\n0123456789abcdef");
            if !tcp::send(cfd, resp[..], 2000) { break; }
            if want_close || served >= stop_reqs { break; }
        }
        let _ = tcp::close(cfd);
    }
}

thread_fn bench_s3_accept_loop(lfd: i64, n_conns: i64) {
    var tids: i64[>..] = [];
    for _ in 0..n_conns {
        let cfd, ok_a = tcp::accept(lfd, 3000);
        if !ok_a { break; }
        tids.push(thread_spawn(bench_http_conn, cfd));
    }
    for t in tids { let _ = thread_wait(t); }
}

fn bench_3_http_pool_and_s3_par() {
    let n_reqs: i64 = 200;
    let n_ranges: i64 = 16;
    let lfd, ok_l = tcp::listen("127.0.0.1", 0); assert(ok_l);
    defer { let _ = tcp::close(lfd); }
    let port = tcp::local_port(lfd);
    let tid = thread_spawn(bench_http_server, lfd, n_reqs * 2);

    var url: u8[>..] = []; format(url, "http://127.0.0.1:", port, "/ping");
    let opts = http_client::RequestOpts { allow_local: true, timeout_ms: 2000, max_redirects: 0 };
    var hdrs: http_client::Header[>..] = [];
    var resp = http_client::Response {};
    var dns = http_client::DnsCache {};

    // Fresh `Connection: close` (200 reqs)
    let t_fresh0 = clock_ns();
    for _ in 0..n_reqs {
        http_client::request("GET", url[..], hdrs[..], "", opts, dns, resp);
        assert(resp.ok && resp.status == 200 && resp.body.len == 16);
    }
    let t_fresh_us = (clock_ns() - t_fresh0) / 1000;

    // Pooled keep-alive `HttpConnPool` (200 reqs)
    var pool = http_client::HttpConnPool {};
    defer http_client::pool_close(pool);
    let t_pool0 = clock_ns();
    for _ in 0..n_reqs {
        http_client::request_pooled("GET", url[..], hdrs[..], "", opts, dns, pool, resp);
        assert(resp.ok && resp.status == 200 && resp.body.len == 16);
    }
    let t_pool_us = (clock_ns() - t_pool0) / 1000;
    assert(pool.hits >= n_reqs - 2);
    http_client::pool_close(pool);
    let _ = thread_wait(tid);

    // S3 `get_ranges_par` 16 x 16 KiB (1w vs 4w, dedicated concurrent listener!)
    let sfd, ok_sl = tcp::listen("127.0.0.1", 0); assert(ok_sl);
    defer { let _ = tcp::close(sfd); }
    let sport = tcp::local_port(sfd);
    // 1w uses 1 keep-alive conn + 4w uses 4 concurrent keep-alive conns = 5 conns total!
    let stid = thread_spawn(bench_s3_accept_loop, sfd, 5);
    var ep: u8[>..] = []; format(ep, "http://127.0.0.1:", sport);
    var cli = s3::S3Client {};
    s3::client_init(cli, s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "bkt",
        access_key: "AK", secret_key: "SK", allow_local: true, timeout_ms: 2000,
    });
    defer s3::client_close(cli);
    var ranges: s3::ByteRange[>..] = [];
    for i in 0..n_ranges { ranges.push(s3::ByteRange { off: i * 16384, len: 16384 }); }
    var ob1 = csr::CsrBytes {};
    let t_s1_0 = clock_ns();
    assert(s3::get_ranges_par(cli, "obj.bin", ranges[..], ob1, 1));
    let t_s1_us = (clock_ns() - t_s1_0) / 1000;
    s3::client_close(cli);

    var rpool = s3::S3RangePool {};
    let pcfg = s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "bkt",
        access_key: "AK", secret_key: "SK", allow_local: true, timeout_ms: 2000,
    };
    s3::s3_range_pool_open(rpool, pcfg, 4);
    defer s3::s3_range_pool_close(rpool);
    var ob4 = csr::CsrBytes {};
    // Warm up the 4 persistent keep-alive connections once, then measure warm parallel fetch!
    assert(s3::s3_range_pool_get(rpool, "obj.bin", ranges[..], ob4));
    let t_s4_0 = clock_ns();
    assert(s3::s3_range_pool_get(rpool, "obj.bin", ranges[..], ob4));
    let t_s4_us = (clock_ns() - t_s4_0) / 1000;
    assert(ob1.data.len == n_ranges * 16384 && ob1.data[..] == ob4.data[..]);
    s3::s3_range_pool_close(rpool);
    let _ = thread_wait(stid);
    print("BENCH_45B_HTTP_POOL_200: fresh_us=", t_fresh_us, " pool_us=", t_pool_us,
          " hits=", pool.hits, " speedup_x100=", (t_fresh_us * 100) / max(1, t_pool_us));
    print("BENCH_45B_S3_RANGES_16x16K: seq1w_us=", t_s1_us, " par4w_pool_us=", t_s4_us, " bytes=", ob4.data.len);
}

fn bench_4_wire_crdt_and_relays() {
    var s = sim::Sim {}; sim::init_seed(s, 4599, 1000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 8192);
    var core = gfork_core::GforkCore {}; assert(gfork_core::open_sim(core, dev, s));
    var kv = gfork_kv::GforkKV {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: true, durability: gfork_kv::Durability.Volatile }));

    var gc = gfork_crdt::GCounter {};
    var dgc = gfork_crdt::GCounter {};
    assert(gfork_crdt::gcounter_inc(gc, 1, 7, dgc));
    var p1: u8[>..] = [];
    gfork_crdt::encode_gcounter_delta(gc, p1);
    var cwire: u8[>..] = [];
    assert(gfork_crdt::encode_delta_group(gfork_crdt::KIND_GCOUNTER, 0, 1, p1[..], cwire));
    var req: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_CRDT_SYNC, 1, "crdt:bench", cwire[..], req);
    var tx: u8[>..] = [];
    var wsc = gfork_wire::WireScratch {};
    let n_crdt: i64 = 2000;
    let tc0 = clock_ns();
    for _ in 0..n_crdt {
        tx.clear();
        let c, _ = gfork_wire::dispatch_wire_pipeline_with(kv, core, dev, s, req[..], tx, wsc);
        assert(c == req.len);
    }
    let tc_ns = clock_ns() - tc0;

    var part = gfork_stream::StreamPartition {};
    assert(gfork_stream::stream_open(part, "bench_rel"));
    var nr = gfork_relays::NatsRelay {};
    var ntx: u8[>..] = [];
    assert(gfork_relays::nats_handle_bytes(nr, part, core, dev, s, "SUB sensors.* 1\r\n", ntx) > 0);
    let n_rel: i64 = 1000;
    let tn0 = clock_ns();
    for _ in 0..n_rel {
        ntx.clear();
        let c = gfork_relays::nats_handle_bytes(nr, part, core, dev, s, "PUB sensors.t 12\r\n{\"temp\":225}\r\n", ntx);
        assert(c > 0);
    }
    let tn_ns = clock_ns() - tn0;

    var mr = gfork_relays::MqttRelay {};
    var mp: u8[>..] = [];
    gfork_relays::mqtt_encode_publish("iot/dev1", "{\"temp\":225}", 1, 1, mp);
    var mtx: u8[>..] = [];
    let tm0 = clock_ns();
    for _ in 0..n_rel {
        mtx.clear();
        let c, cl = gfork_relays::mqtt_handle_packet(mr, part, core, dev, s, mp[..], mtx);
        assert(c == mp.len && !cl);
    }
    let tm_ns = clock_ns() - tm0;

    print("BENCH_45B_WIRE_RELAYS: crdt_sync_ns=", tc_ns / n_crdt,
          " nats_pub_ns=", tn_ns / n_rel,
          " mqtt_pub_ns=", tm_ns / n_rel);
}

fn main() {
    bench_1_active_pair_arena();
    bench_2_egraph_par_and_proof();
    bench_3_http_pool_and_s3_par();
    bench_4_wire_crdt_and_relays();
}
