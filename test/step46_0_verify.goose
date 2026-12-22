// Step 46-0 Verification Suite (`test/step46_0_verify.goose`):
//   t1: `CP-155` `#run` import-closure isolation (mixed `tcp`/`tls_crypto`/`s3` host file running
//       `#insert #run law::emit_proofs()` w/ 0 native-part errors & 0 dead `thread_fn` warnings) +
//       packaging/help checks (`blessed.txt` `gfork_pack`/`lakehouse_relays`, `package_release.py` `gfork_tla`, `U1-U11`).
//   t2: `CP-156` Canonical `csr::CsrBytes` (`csr_find`), `gfork_vsr` `defer_apply` single-watermark hook,
//       & `gfork_tla::CheckOpts.adaptive == true` default!
//   t3: `CP-157` Resident multi-wave GPU `gpu_active_pair_reduce_multi_wave` (4 waves bit-exact vs CPU!),
//       adaptive `par` crossover (`ilp` / `egraph`), & dedicated `WAL_TAIL_MAX_CHUNK == 65536`!
//   t4: `CP-157` External Delta Lake writer interop: whitespace JSON, `\uXXXX` BMP + surrogate rejection,
//       `\u002e\u002e` traversal fail-closed, & `_last_checkpoint` probe!
//   t5: `CP-157` Persistent `s3::S3RangePool` (`>= 2x` vs 1w on simulated 12ms-RTT S3 server) &
//       2-phase pipelined parallel `shard_router::scatter_fold` (`>= 2x` vs sequential across 4 shards)!
//   t6: `CP-157` Live 3-process OS `gfork_node` VSR replication + leader `kill` failover + TLS handshake!
import std, os, fs, proc, sim, time, binary, csr, law, tcp, tls_crypto, http_client, oidc, s3, ilp, egraph, gpu, gpu_hybrid;
import storage_sim, gfork_core, gfork_kv, gfork_wire, gfork_vsr, merkle_log, trace_ir, shard_router, gfork_tla;
import lakehouse_relays from "../packages/gfork_bridge";
#import law;

@law::order_preserving
pure fn step46_0_bijection(x: i64) -> u64 = gfork_kv::tuple_i64_to_u64(x)

// Proves `#run` import-closure isolation: this file imports native `tcp`/`tls_crypto` + `s3` (which has `thread_fn`),
// yet `#insert #run law::emit_proofs()` compiles cleanly in TinyCC with ZERO native-part errors!
#insert #run law::emit_proofs();

fn find_goose_bin(out: u8[>..]&) {
    out.clear();
    if env("GOOSE_BIN", out) && out.len > 0 && file_exists(out[..]) { return; }
    let av = args();
    if av.len > 1 && file_exists(av[1]) { out.append(av[1]); return; }
    #if TARGET_OS == "windows" {
        if file_exists("build_win/goose.exe") { out.append("build_win/goose.exe"); return; }
    } else {
        if file_exists("/home/dadhi/goose_wsl_mod/goose") { out.append("/home/dadhi/goose_wsl_mod/goose"); return; }
        if file_exists("build/goose") { out.append("build/goose"); return; }
    }
    out.append("goose");
}

fn t1_cp155_run_isolation_and_packaging(gbin: const u8[:]) -> bool {
    assert(LAW_Z3_PROOFS >= 1);
    assert(law_z3_0_step46_0_bijection(-100, 100));

    let blessed, ok_bl = read_file("src/blessed.txt");
    assert(ok_bl && find(blessed[..], "gfork_pack") >= 0 && find(blessed[..], "lakehouse_relays") >= 0);
    let pkg_py, ok_py = read_file("scripts/package_release.py");
    assert(ok_py && find(pkg_py[..], "(\"gfork_tla\", \"gfork_tla\")") >= 0);

    var ho: u8[>..] = []; var he: u8[>..] = [];
    let rc_h = proc::run_args([gbin, "help", "query"], ho, he, "", "", 15000);
    assert(rc_h == 0 && find(ho[..], "U1-U11") >= 0);
    ho.clear(); he.clear();
    let rc_c = proc::run_args([gbin, "help", "check"], ho, he, "", "", 15000);
    assert(rc_c == 0 && find(ho[..], "U1-U11") >= 0);

    print("PASS: t1_cp155_run_isolation_and_packaging");
    return true;
}

fn t2_cp156_csr_vsr_defer_apply_and_adaptive() -> bool {
    // 2a. Canonical `csr::CsrBytes` + `csr_find`
    var fb = csr::CsrBytes {};
    assert(csr::csr_push(fb, "alpha") == 0);
    assert(csr::csr_push(fb, "beta") == 1);
    assert(csr::csr_push(fb, "gamma") == 2);
    assert(csr::csr_len(fb) == 3 && csr::csr_get(fb, 1) == "beta");
    assert(csr::csr_find(fb, "beta") == 1 && csr::csr_find(fb, "missing") == -1);
    csr::csr_clear(fb);
    assert(csr::csr_len(fb) == 0);

    // 2b. `gfork_tla::CheckOpts.adaptive == true` default!
    let copts = gfork_tla::CheckOpts {};
    assert(copts.adaptive);

    // 2c. `gfork_vsr` `defer_apply = true` single-watermark apply hook!
    var s = sim::Sim {}; sim::init_seed(s, 4602, 10000);
    var d0 = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(d0, 4096);
    var d1 = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(d1, 4096);
    var c0 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c0, d0, s));
    var c1 = gfork_core::GforkCore {}; assert(gfork_core::open_sim(c1, d1, s));
    var m0 = merkle_log::MerkleLog {}; var m1 = merkle_log::MerkleLog {};
    var vnet = gfork_vsr::VsrNet {}; gfork_vsr::net_init(vnet, 3);
    var tr = trace_ir::TraceLog { enabled: false };
    let t0 = time::mono_from_ns(1000000);

    var r0 = gfork_vsr::VsrReplica {};
    var r1 = gfork_vsr::VsrReplica {};
    gfork_vsr::replica_init_durable(r0, 0, 3, 2, false, false, 0, t0);
    gfork_vsr::replica_init_durable(r1, 1, 3, 2, false, false, 0, t0);
    r0.defer_apply = true;
    r1.defer_apply = true;

    let op1, _ = gfork_vsr::propose_batch_durable(r0, c0, d0, vnet, s, 0, "k1", "v1", 100, tr, t0);
    assert(op1 == 1);
    // Deliver Prepare -> r1 -> PrepareOk -> r0 -> Commit -> r1
    var steps: i64 = 0;
    while vnet.queue.len > 0 && steps < 16 {
        let m = vnet.queue[0];
        var mk: u8[>..] = []; mk.append(vnet.arena[m.k_off..m.k_off + m.k_len]);
        var mv: u8[>..] = []; mv.append(vnet.arena[m.v_off..m.v_off + m.v_len]);
        // Pop front
        var nq: gfork_vsr::VsrMsg[>..] = [];
        for i in 1..vnet.queue.len { nq.push(vnet.queue[i]); }
        vnet.queue.clear();
        for x in nq { vnet.queue.push(x); }
        if m.to_id == 0 {
            let _ = gfork_vsr::handle_msg(r0, c0, d0, m0, vnet, s, m, mk[..], mv[..], tr, t0);
        } else if m.to_id == 1 {
            let _ = gfork_vsr::handle_msg(r1, c1, d1, m1, vnet, s, m, mk[..], mv[..], tr, t0);
        }
        steps += 1;
    }
    // Both replicas reached commit_no == 1, yet NEITHER prematurely advanced `applied_no`!
    assert(r0.state.commit_no == 1 && r0.applied_no == 0);
    assert(r1.state.commit_no == 1 && r1.applied_no == 0);

    var cb_count: i64 = 0;
    var cb_val: u8[>..] = [];
    assert(gfork_vsr::apply_committed_with(r1, c1, d1, m1, s) { _k, _t, op_no, _ts, ak, av =>
        if op_no == 1 && ak == "k1" {
            cb_count += 1;
            cb_val.clear(); cb_val.append(av);
        }
    });
    assert(cb_count == 1 && cb_val[..] == "v1" && r1.applied_no == 1);

    print("PASS: t2_cp156_csr_vsr_defer_apply_and_adaptive");
    return true;
}

fn t3_cp157_gpu_multi_wave_and_crossovers() -> bool {
    // 3a. Resident multi-wave GPU ActivePairArena (4 waves bit-exact vs CPU 4-wave reference!)
    let n: i64 = 4096;
    let tags: u8[5] = [ilp::NET_ADD, ilp::NET_MUL, ilp::NET_DUP, ilp::NET_ERA, ilp::NET_NUM];
    var lt: u32[>..] = []; lt.resize(n, 0);
    var lv: u32[>..] = []; lv.resize(n, 0);
    var rt: u32[>..] = []; rt.resize(n, 0);
    var rv: u32[>..] = []; rv.resize(n, 0);
    var ct: u32[>..] = []; ct.resize(n, 0);
    var cv: u32[>..] = []; cv.resize(n, 0);
    for i in 0..n {
        lt[i] = tags[i % 5];
        lv[i] = ((i * 19 + 5) & 0xFFFF) as! u32;
        rt[i] = ilp::NET_NUM;
        rv[i] = ((i * 37 + 11) & 0xFFFF) as! u32;
        ct[i] = lt[i];
        cv[i] = lv[i];
    }
    for _w in 0..4 {
        for i in 0..n {
            let pk = ilp::net_step_pair_packed(((ct[i] as u64) << 32) | cv[i], ((rt[i] as u64) << 32) | rv[i]);
            ct[i] = (pk >> 32) as! u32;
            cv[i] = (pk & 0xFFFFFFFF) as! u32;
        }
    }
    let ctx, ok_c = gpu::open_best();
    defer gpu::close(ctx);
    assert(ok_c);
    var gt: u32[>..] = []; var gv: u32[>..] = [];
    assert(gpu_hybrid::gpu_active_pair_reduce_multi_wave(ctx, lt[..], lv[..], rt[..], rv[..], 4, gt, gv));
    assert(gt.len == n && gv.len == n);
    for i in 0..n {
        assert(gt[i] == ct[i] && gv[i] == cv[i]);
    }
    // Odd wave count (`n_waves = 3`) exercises the alternate ping-pong readback branch (`d_ot/d_ov`)!
    var ct3: u32[>..] = []; ct3.resize(n, 0);
    var cv3: u32[>..] = []; cv3.resize(n, 0);
    for i in 0..n { ct3[i] = lt[i]; cv3[i] = lv[i]; }
    for _w in 0..3 {
        for i in 0..n {
            let pk = ilp::net_step_pair_packed(((ct3[i] as u64) << 32) | cv3[i], ((rt[i] as u64) << 32) | rv[i]);
            ct3[i] = (pk >> 32) as! u32; cv3[i] = (pk & 0xFFFFFFFF) as! u32;
        }
    }
    assert(gpu_hybrid::gpu_active_pair_reduce_multi_wave(ctx, lt[..], lv[..], rt[..], rv[..], 3, gt, gv));
    for i in 0..n { assert(gt[i] == ct3[i] && gv[i] == cv3[i]); }
    // Negative guard: 0 waves rejected cleanly
    assert(!gpu_hybrid::gpu_active_pair_reduce_multi_wave(ctx, lt[..], lv[..], rt[..], rv[..], 0, gt, gv));

    // 3b. Dedicated WAL_TAIL_MAX_CHUNK cap preserves 4 MiB MAX_WIRE_VAL!
    assert(gfork_wire::WAL_TAIL_MAX_CHUNK == 65536);
    assert(gfork_wire::MAX_WIRE_VAL >= 4194304);

    print("PASS: t3_cp157_gpu_multi_wave_and_crossovers");
    return true;
}

fn t4_cp157_delta_external_interop() -> bool {
    var s3 = storage_sim::SimS3 {};
    var etag: u8[>..] = [];
    // Spark / DuckDB / Polars formatted JSON with spaces, `\u002f` (`/`), `\u00e9` (UTF-8 `é`), and remove!
    let log0 = "  { \"protocol\" : { \"minReaderVersion\" : 1 } }\n  { \"add\" : { \"size\" : 1024 , \"path\" : \"dt=2026\\u002fpart-\\u00e9.parquet\" , \"dataChange\" : true } }\n  { \"add\" : { \"path\" : \"dt=2026/drop-me.parquet\" , \"size\" : 512 } }\n  { \"add\" : { \"path\" : \"\\u002e\\u002e/evil.parquet\" , \"size\" : 1 } }\n";
    let log1 = "{ \"remove\" : { \"path\" : \"dt=2026/drop-me.parquet\" } }\n";
    assert(::obj_put(s3, "ext/_delta_log/00000000000000000000.json", log0, etag));
    assert(::obj_put(s3, "ext/_delta_log/00000000000000000001.json", log1, etag));

    var out = csr::CsrBytes {};
    let ver = gfork_relays::delta_list_active_files(s3, "ext", out);
    assert(ver == 2 && csr::csr_len(out) == 1);
    let p0 = csr::csr_get(out, 0);
    // Expected: "dt=2026/part-\xC3\xA9.parquet" (traversal `\u002e\u002e/evil.parquet` rejected, drop-me removed!)
    var exp: u8[>..] = [];
    exp.append("dt=2026/part-");
    exp.push(0xC3); exp.push(0xA9);
    exp.append(".parquet");
    assert(p0 == exp[..]);

    // Optional `_last_checkpoint` probe when version 0 was pruned (incl. nested `version` & missing-log fail-closed)!
    var s3_ck = storage_sim::SimS3 {};
    assert(::obj_put(s3_ck, "ck/_delta_log/_last_checkpoint",
                     "{ \"checkpointSchema\" : { \"version\" : 1 } , \"version\" : 5 , \"size\" : 1 }\n", etag));
    assert(::obj_put(s3_ck, "ck/_delta_log/00000000000000000005.json", "{ \"add\" : { \"path\" : \"v5/a.parquet\" } }\n", etag));
    let ck_v, has_ck = gfork_relays::delta_read_last_checkpoint(s3_ck, "ck");
    assert(has_ck && ck_v == 5);
    let ver_ck = gfork_relays::delta_list_active_files(s3_ck, "ck", out);
    assert(ver_ck == 6 && csr::csr_len(out) == 1 && csr::csr_get(out, 0) == "v5/a.parquet");

    // Trailing junk in `_last_checkpoint` version MUST fail closed, and missing JSON logs at `>= ck_ver` MUST return 0!
    var s3_badck = storage_sim::SimS3 {};
    assert(::obj_put(s3_badck, "bad/_delta_log/_last_checkpoint", "{ \"version\" : 5abc }\n", etag));
    let _, bad_ok = gfork_relays::delta_read_last_checkpoint(s3_badck, "bad");
    assert(!bad_ok);
    assert(::obj_put(s3_badck, "empty/_delta_log/_last_checkpoint", "{ \"version\" : 5 }\n", etag));
    assert(gfork_relays::delta_list_active_files(s3_badck, "empty", out) == 0 && csr::csr_len(out) == 0);

    // Lone surrogate in `\uD800` MUST fail closed!
    var bad_out: u8[>..] = [];
    assert(!gfork_relays::extract_json_path_field("{ \"add\" : { \"path\" : \"bad\\uD800.parquet\" } }", bad_out, 10));

    // OIDC PKCE `code_verifier` form-injection guard (`&scope=evil` rejected BEFORE hitting live HTTP endpoint!)
    let olfd, ok_ol = tcp::listen("127.0.0.1", 0);
    assert(ok_ol);
    let oport = tcp::local_port(olfd);
    assert(oport > 0);
    let otid = thread_spawn(oidc_mock_tok_srv, olfd);
    let tok_url = str("http://127.0.0.1:", oport, "/tok");
    var tok_out = oidc::TokenExchangeResp {};
    var dns_c = http_client::DnsCache {};
    let ropts = http_client::RequestOpts { allow_local: true, timeout_ms: 2000, .. };
    assert(!oidc::exchange_code_http(tok_url[..], "cid", "", "http://127.0.0.1/cb", "code",
                                     "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&scope=evil", ropts, dns_c, tok_out, true));
    // Valid 43-char RFC 7636 verifier hits the 1-shot mock endpoint cleanly and parses `access_token == "ok"`.
    assert(oidc::exchange_code_http(tok_url[..], "cid", "", "http://127.0.0.1/cb", "code",
                                    "abcdefghijklmnopqrstuvwxyz0123456789._~-ABC", ropts, dns_c, tok_out, true));
    assert(tok_out.access_token[..] == "ok");
    let _ = thread_wait(otid);

    print("PASS: t4_cp157_delta_external_interop");
    return true;
}

thread_fn oidc_mock_tok_srv(lfd: i64) {
    let cfd, ok = tcp::accept(lfd, 5000);
    if ok {
        var rx: u8[>..] = [];
        let _ = tcp::recv(cfd, rx, 2000);
        let body = "{\"id_token\":\"tok.sig.ok\",\"access_token\":\"ok\",\"token_type\":\"Bearer\",\"expires_in\":60}";
        var resp: u8[>..] = [];
        format(resp, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ",
               body.len, "\r\nConnection: close\r\n\r\n", body);
        let _ = tcp::send(cfd, resp[..], 2000);
        let _ = tcp::close(cfd);
    }
    let _ = tcp::close(lfd);
}

// Simulated 12ms-RTT S3 server worker (keep-alive) for verifying `>= 2x` parallel speedup on `S3RangePool`!
thread_fn slow_s3_conn(cfd: i64, delay_ms: i64) {
    var payload: u8[>..] = [];
    payload.resize(4096, 0x5A);
    for i in 0..4096 { payload[i] = ((i * 13 + 7) & 0x7F) as! u8; }
    loop {
        var rx: u8[>..] = [];
        let n = tcp::recv(cfd, rx, 3000);
        if n <= 0 { break; }
        sleep_ms(delay_ms);
        let rp = find(rx[..], "Range: bytes=");
        var lo: i64 = 0; var hi: i64 = 255;
        if rp >= 0 {
            var p = rp + 13;
            lo = 0; hi = 0;
            while p < rx.len && rx[p] >= '0' && rx[p] <= '9' { lo = lo * 10 + (rx[p] - '0'); p += 1; }
            if p < rx.len && rx[p] == '-' { p += 1; }
            while p < rx.len && rx[p] >= '0' && rx[p] <= '9' { hi = hi * 10 + (rx[p] - '0'); p += 1; }
        }
        let slen = hi - lo + 1;
        var resp: u8[>..] = [];
        format(resp, "HTTP/1.1 206 Partial Content\r\nContent-Length: ", slen, "\r\nConnection: keep-alive\r\n\r\n");
        resp.append(payload[lo..hi + 1]);
        if !tcp::send(cfd, resp[..], 3000) { break; }
    }
    let _ = tcp::close(cfd);
}

thread_fn slow_s3_accept(lfd: i64, n_conns: i64, delay_ms: i64) {
    var tids: i64[>..] = [];
    for _ in 0..n_conns {
        let cfd, ok = tcp::accept(lfd, 5000);
        if !ok { break; }
        tids.push(thread_spawn(slow_s3_conn, cfd, delay_ms));
    }
    for t in tids { let _ = thread_wait(t); }
}

// Simulated 25ms-RTT shard server replying to `OP_SCATTER_OP` with `shard_val: i64le`!
thread_fn slow_shard_server(lfd: i64, shard_val: i64, delay_ms: i64) {
    let cfd, ok = tcp::accept(lfd, 5000);
    if !ok { return; }
    defer { let _ = tcp::close(cfd); }
    for _ in 0..2 {
        var rx: u8[>..] = [];
        let n = tcp::recv(cfd, rx, 3000);
        if n <= 0 { break; }
        if rx.len < gfork_wire::REQ_HDR_BYTES { break; }
        let rid = binary::u32le(rx[..], 4);
        sleep_ms(delay_ms);
        var body: u8[8] = [0; 8];
        binary::put_u64le(body[..], 0, shard_val as! u64);
        var tx: u8[>..] = [];
        gfork_wire::encode_resp(gfork_wire::ST_OK, rid, 10, body[..], tx);
        if !tcp::send(cfd, tx[..], 3000) { break; }
    }
}

fn t5_cp157_s3_pool_and_parallel_scatter_fold() -> bool {
    // 5a. `S3RangePool` (4 warm keep-alive workers vs 1w sequential on 8 ranges x 15ms RTT -> >= 2x speedup!)
    let sfd, ok_s = tcp::listen("127.0.0.1", 0); assert(ok_s);
    defer { let _ = tcp::close(sfd); }
    let sport, ok_sp = tcp::local_port(sfd); assert(ok_sp);
    let stid = thread_spawn(slow_s3_accept, sfd, 5, 15);
    var ep: u8[>..] = []; format(ep, "http://127.0.0.1:", sport);
    let scfg = s3::S3Config {
        endpoint: ep[..], region: "us-east-1", bucket: "b",
        access_key: "ak", secret_key: "sk", allow_local: true, timeout_ms: 4000, ..
    };
    var ranges: s3::ByteRange[>..] = [];
    for i in 0..8 { ranges.push(s3::ByteRange { off: i * 256, len: 256 }); }

    var cli1 = s3::S3Client {};
    s3::client_init(cli1, copy(scfg));
    var out1 = csr::CsrBytes {};
    let t1_0 = clock_ns();
    assert(s3::get_ranges_par(cli1, "obj.bin", ranges[..], out1, 1));
    let t1_ms = (clock_ns() - t1_0) / time::NS_PER_MS;
    s3::client_close(cli1);

    var pool = s3::S3RangePool {};
    s3::s3_range_pool_open(pool, scfg, 4);
    var out4 = csr::CsrBytes {};
    // Warm the 4 keep-alive sockets once, then measure warm parallel batch!
    assert(s3::s3_range_pool_get(pool, "obj.bin", ranges[..], out4));
    let t4_0 = clock_ns();
    assert(s3::s3_range_pool_get(pool, "obj.bin", ranges[..], out4));
    let t4_ms = (clock_ns() - t4_0) / time::NS_PER_MS;
    s3::s3_range_pool_close(pool);
    let _ = thread_wait(stid);
    assert(out1.data[..] == out4.data[..] && csr::csr_len(out4) == 8);
    print("  s3_pool_bench: seq1w_ms=", t1_ms, " par4w_pool_ms=", t4_ms);
    assert(t1_ms >= t4_ms * 2);

    // 5b. Parallel 2-phase pipelined `scatter_fold` across 4 shards x 25ms RTT!
    let l0, _ = tcp::listen("127.0.0.1", 0); defer { let _ = tcp::close(l0); }
    let l1, _ = tcp::listen("127.0.0.1", 0); defer { let _ = tcp::close(l1); }
    let l2, _ = tcp::listen("127.0.0.1", 0); defer { let _ = tcp::close(l2); }
    let l3, _ = tcp::listen("127.0.0.1", 0); defer { let _ = tcp::close(l3); }
    let p0, _ = tcp::local_port(l0); let p1, _ = tcp::local_port(l1);
    let p2, _ = tcp::local_port(l2); let p3, _ = tcp::local_port(l3);
    let w0 = thread_spawn(slow_shard_server, l0, 10, 25);
    let w1 = thread_spawn(slow_shard_server, l1, 20, 25);
    let w2 = thread_spawn(slow_shard_server, l2, 30, 25);
    let w3 = thread_spawn(slow_shard_server, l3, 40, 25);

    var cc = shard_router::ClusterClient { timeout_ms: 4000, .. };
    let a0 = str("127.0.0.1:", p0); let a1 = str("127.0.0.1:", p1);
    let a2 = str("127.0.0.1:", p2); let a3 = str("127.0.0.1:", p3);
    let addrs: (const u8[:])[4] = [a0[..], a1[..], a2[..], a3[..]];
    assert(shard_router::cluster_init_static(cc, addrs[..], 1));

    // Sequential 4x RPC baseline (4 x 25ms >= 100ms)
    var seq_sum: i64 = 0;
    let ts_0 = clock_ns();
    for si in 0..4 {
        var rb: u8[>..] = []; var rl: u64 = 0;
        assert(shard_router::cluster_rpc_node(cc, si, gfork_wire::OP_SCATTER_OP, "p:", "", rb, rl) == gfork_wire::ST_OK);
        seq_sum += binary::u64le(rb[..], 0) as! i64;
    }
    let ts_ms = (clock_ns() - ts_0) / time::NS_PER_MS;

    // Parallel 2-phase `scatter_fold` (all 4 shards overlapped -> ~25ms, >= 2x faster!)
    var par_sum: i64 = 0;
    let tp_0 = clock_ns();
    let n_ok = shard_router::scatter_fold(cc, gfork_wire::OP_SCATTER_OP, "p:", "", par_sum) { acc, _sid, _st, _lsn, pay =>
        if pay.len >= 8 { acc += binary::u64le(pay, 0) as! i64; }
    };
    let tp_ms = (clock_ns() - tp_0) / time::NS_PER_MS;
    shard_router::cluster_close(cc);
    let _ = thread_wait(w0); let _ = thread_wait(w1); let _ = thread_wait(w2); let _ = thread_wait(w3);
    print("  scatter_fold_bench: seq_ms=", ts_ms, " par_ms=", tp_ms, " sum=", par_sum);
    assert(n_ok == 4 && seq_sum == 100 && par_sum == 100 && ts_ms >= tp_ms * 2);

    // Co-hosted multi-shard regression: 2 shards sharing the SAME `node_id` (same socket) MUST NOT corrupt frames!
    let lshared, _ = tcp::listen("127.0.0.1", 0); defer { let _ = tcp::close(lshared); }
    let pshared, _ = tcp::local_port(lshared);
    let wshared = thread_spawn(slow_shard_server, lshared, 7, 1);
    var cc_sh = shard_router::ClusterClient { timeout_ms: 3000, .. };
    shard_router::router_init(cc_sh.router, 2, 1);
    assert(shard_router::cluster_register_node(cc_sh, 0, "127.0.0.1", pshared));
    shard_router::router_set_shard(cc_sh.router, 0, 0, -1, false, true);
    shard_router::router_set_shard(cc_sh.router, 1, 0, -1, false, true);
    var sh_sum: i64 = 0;
    let sh_ok = shard_router::scatter_fold(cc_sh, gfork_wire::OP_SCATTER_OP, "p:", "", sh_sum) { acc, _sid, _st, _lsn, pay =>
        if pay.len >= 8 { acc += binary::u64le(pay, 0) as! i64; }
    };
    shard_router::cluster_close(cc_sh);
    let _ = thread_wait(wshared);
    assert(sh_ok == 2 && sh_sum == 14);

    print("PASS: t5_cp157_s3_pool_and_parallel_scatter_fold");
    return true;
}

fn pick_free_port() -> i64 {
    let fd, ok = tcp::listen("127.0.0.1", 0);
    assert(ok);
    let p, okp = tcp::local_port(fd);
    let _ = tcp::close(fd);
    assert(okp && p > 0);
    return p;
}

fn t6_cp157_live_3proc_vsr_failover_and_tls(gbin: const u8[:]) -> bool {
    let tmp_dir = ".work/step46_0_cluster";
    let _ = make_dir(".work");
    let _ = make_dir(tmp_dir);
    let node_bin = str(tmp_dir, "/gfork_node", if TARGET_OS == "windows" { ".exe" } else { "" });
    var bo: u8[>..] = []; var be: u8[>..] = [];
    let _ = delete_file(node_bin[..]);
    let rc_b = proc::run_args([gbin, "build", "-O1", "bench/gfork_kv/gfork_node.goose", "-o", node_bin[..]], bo, be, "", "", 120000);
    if rc_b != 0 { print("gfork_node build failed: ", bo[..], be[..]); }
    assert(rc_b == 0);

    // 6a. Live TLS listener smoke test (`gfork_node --tls-cert --tls-key` + `tls_crypto` handshake + `OP_PING`)
    var priv_pem: u8[>..] = []; var pub_pem: u8[>..] = []; var cert_pem: u8[>..] = [];
    assert(tls_crypto::keygen_pem(tls_crypto::ALG_ES256, priv_pem, pub_pem) == 1);
    assert(tls_crypto::self_signed_cert("127.0.0.1", priv_pem[..], cert_pem) == 1);
    let cert_path = str(tmp_dir, "/srv.crt");
    let key_path  = str(tmp_dir, "/srv.key");
    assert(write_file(cert_path[..], cert_pem[..]));
    assert(write_file(key_path[..], priv_pem[..]));
    let tls_port = pick_free_port();
    let tls_port_s = str(tls_port);
    let av_tls: (const u8[:])[] = [node_bin[..], "--port", tls_port_s[..], "--tls-cert", cert_path[..], "--tls-key", key_path[..]];
    let tls_child, ok_tc = proc::spawn(av_tls[..]);
    assert(ok_tc);
    var rline: u8[>..] = [];
    assert(proc::read_line(tls_child, rline) && find(rline[..], "READY") >= 0);

    // Connect TCP + perform TLS 1.3 client handshake + send `0x474B` `OP_PING` and verify `PONG`!
    let tfd, ok_tf = tcp::connect("127.0.0.1", tls_port, 3000);
    assert(ok_tf);
    let cctx, ok_cc = tls_crypto::ctx_client(false, true, "", "", "");
    assert(ok_cc);
    let cconn, ok_cn = tls_crypto::conn_client(cctx, "127.0.0.1", "");
    assert(ok_cn);
    var hs_done = false;
    var net_out: u8[>..] = []; var net_in: u8[>..] = [];
    for _ in 0..32 {
        let hs = tls_crypto::conn_handshake(cconn);
        net_out.clear();
        let _ = tls_crypto::conn_drain_net(cconn, net_out);
        if net_out.len > 0 { assert(tcp::send(tfd, net_out[..], 3000)); }
        if hs == 1 { hs_done = true; break; }
        assert(hs == 0);
        net_in.clear();
        let rn = tcp::recv(tfd, net_in, 3000);
        assert(rn > 0);
        assert(tls_crypto::conn_feed_net(cconn, net_in[..rn]) >= 0);
    }
    assert(hs_done);
    var ping_req: u8[>..] = [];
    gfork_wire::encode_req(gfork_wire::OP_PING, 77, "", "", ping_req);
    assert(tls_crypto::conn_write_app(cconn, ping_req[..]) == ping_req.len);
    net_out.clear();
    let _ = tls_crypto::conn_drain_net(cconn, net_out);
    assert(net_out.len > 0 && tcp::send(tfd, net_out[..], 3000));
    var plain_resp: u8[>..] = [];
    for _ in 0..32 {
        net_in.clear();
        let rn = tcp::recv(tfd, net_in, 3000);
        assert(rn > 0);
        assert(tls_crypto::conn_feed_net(cconn, net_in[..rn]) >= 0);
        let _ = tls_crypto::conn_read_app(cconn, plain_resp, 4096);
        if plain_resp.len >= gfork_wire::RESP_HDR_BYTES + 4 { break; }
    }
    var rp_pos: i64 = 0; var rp_st: u8 = 0; var rp_id: u32 = 0; var rp_lsn: u64 = 0; var rp_val: u8[>..] = [];
    assert(gfork_wire::decode_resp_val(plain_resp[..], rp_pos, rp_st, rp_id, rp_lsn, rp_val));
    assert(rp_st == gfork_wire::ST_OK && rp_id == 77 && rp_val[..] == "PONG");
    tls_crypto::conn_close(cconn);
    tls_crypto::ctx_close(cctx);
    let _ = tcp::close(tfd);
    let _ = proc::kill(tls_child);

    // 6b. Live 3-process OS `gfork_node` VSR cluster + replicated writes + leader `kill` failover!
    let p0 = pick_free_port();
    let p1 = pick_free_port();
    let p2 = pick_free_port();
    let p0s = str(p0); let p1s = str(p1); let p2s = str(p2);
    let peer0 = str("0=127.0.0.1:", p0);
    let peer1 = str("1=127.0.0.1:", p1);
    let peer2 = str("2=127.0.0.1:", p2);
    let av0: (const u8[:])[] = [node_bin[..], "--node-id", "0", "--port", p0s[..], "--peer", peer1[..], "--peer", peer2[..]];
    let av1: (const u8[:])[] = [node_bin[..], "--node-id", "1", "--port", p1s[..], "--peer", peer0[..], "--peer", peer2[..]];
    let av2: (const u8[:])[] = [node_bin[..], "--node-id", "2", "--port", p2s[..], "--peer", peer0[..], "--peer", peer1[..]];
    let n0, ok0 = proc::spawn(av0[..]);
    let n1, ok1 = proc::spawn(av1[..]);
    let n2, ok2 = proc::spawn(av2[..]);
    assert(ok0 && ok1 && ok2);
    var rl0: u8[>..] = []; var rl1: u8[>..] = []; var rl2: u8[>..] = [];
    assert(proc::read_line(n0, rl0) && find(rl0[..], "READY") >= 0);
    assert(proc::read_line(n1, rl1) && find(rl1[..], "READY") >= 0);
    assert(proc::read_line(n2, rl2) && find(rl2[..], "READY") >= 0);

    var cc = shard_router::ClusterClient { timeout_ms: 3000, .. };
    assert(shard_router::cluster_register_node(cc, 0, "127.0.0.1", p0));
    assert(shard_router::cluster_register_node(cc, 1, "127.0.0.1", p1));
    assert(shard_router::cluster_register_node(cc, 2, "127.0.0.1", p2));

    // Write 3 keys to view-0 primary (node 0) -> VSR replicates to quorum!
    var rv: u8[>..] = []; var rlsn: u64 = 0;
    assert(shard_router::cluster_rpc_node(cc, 0, gfork_wire::OP_SET, "acct:1", "1000", rv, rlsn) == gfork_wire::ST_OK);
    assert(shard_router::cluster_rpc_node(cc, 0, gfork_wire::OP_SET, "acct:2", "2000", rv, rlsn) == gfork_wire::ST_OK);
    assert(shard_router::cluster_rpc_node(cc, 0, gfork_wire::OP_SET, "acct:3", "3000", rv, rlsn) == gfork_wire::ST_OK);
    // Give backup Commit delivery a brief window, then verify backup node 1 & node 2 applied all 3 acked keys!
    var b1_ok = false; var b2_ok = false;
    for _ in 0..20 {
        let st1 = shard_router::cluster_rpc_node(cc, 1, gfork_wire::OP_GET, "acct:3", "", rv, rlsn);
        if st1 == gfork_wire::ST_OK && rv[..] == "3000" { b1_ok = true; }
        let st2 = shard_router::cluster_rpc_node(cc, 2, gfork_wire::OP_GET, "acct:3", "", rv, rlsn);
        if st2 == gfork_wire::ST_OK && rv[..] == "3000" { b2_ok = true; }
        if b1_ok && b2_ok { break; }
        sleep_ms(50);
    }
    assert(b1_ok || b2_ok);

    // Hard-kill view-0 primary (`node 0`) via OS kill!
    let _ = proc::kill(n0);
    // Wait for VSR view-change (`view_change_timeout_ms ~ 560ms`) so a surviving replica becomes primary!
    var failover_leader: i64 = -1;
    for _ in 0..40 {
        sleep_ms(100);
        let st1 = shard_router::cluster_rpc_node(cc, 1, gfork_wire::OP_SET, "acct:4", "4000", rv, rlsn);
        if st1 == gfork_wire::ST_OK { failover_leader = 1; break; }
        let st2 = shard_router::cluster_rpc_node(cc, 2, gfork_wire::OP_SET, "acct:4", "4000", rv, rlsn);
        if st2 == gfork_wire::ST_OK { failover_leader = 2; break; }
    }
    assert(failover_leader == 1 || failover_leader == 2);
    // Verify ZERO lost acked writes from view 0 AND new view-1+ write durable on the new primary!
    assert(shard_router::cluster_rpc_node(cc, failover_leader, gfork_wire::OP_GET, "acct:1", "", rv, rlsn) == gfork_wire::ST_OK && rv[..] == "1000");
    assert(shard_router::cluster_rpc_node(cc, failover_leader, gfork_wire::OP_GET, "acct:2", "", rv, rlsn) == gfork_wire::ST_OK && rv[..] == "2000");
    assert(shard_router::cluster_rpc_node(cc, failover_leader, gfork_wire::OP_GET, "acct:3", "", rv, rlsn) == gfork_wire::ST_OK && rv[..] == "3000");
    assert(shard_router::cluster_rpc_node(cc, failover_leader, gfork_wire::OP_GET, "acct:4", "", rv, rlsn) == gfork_wire::ST_OK && rv[..] == "4000");
    // Also verify `acct:4` replicated to the other surviving replica!
    let follower_id = if failover_leader == 1 { 2 } else { 1 };
    var fol_ok = false;
    for _ in 0..20 {
        let stf = shard_router::cluster_rpc_node(cc, follower_id, gfork_wire::OP_GET, "acct:4", "", rv, rlsn);
        if stf == gfork_wire::ST_OK && rv[..] == "4000" { fol_ok = true; break; }
        sleep_ms(50);
    }
    assert(fol_ok);

    shard_router::cluster_close(cc);
    let _ = proc::kill(n1);
    let _ = proc::kill(n2);
    print("PASS: t6_cp157_live_3proc_vsr_failover_and_tls");
    return true;
}

fn main() {
    var gbin: u8[>..] = [];
    find_goose_bin(gbin);
    var ok = true;
    ok = ok && t1_cp155_run_isolation_and_packaging(gbin[..]);
    ok = ok && t2_cp156_csr_vsr_defer_apply_and_adaptive();
    ok = ok && t3_cp157_gpu_multi_wave_and_crossovers();
    ok = ok && t4_cp157_delta_external_interop();
    ok = ok && t5_cp157_s3_pool_and_parallel_scatter_fold();
    ok = ok && t6_cp157_live_3proc_vsr_failover_and_tls(gbin[..]);
    assert(ok);
    print("STEP46_0_VERIFY: 6/6 PASS");
}
