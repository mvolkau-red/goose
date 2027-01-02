import std, os, fs, proc, sim, binary, doc, storage_sim, gfork_core, gfork_kv, tcp, gfork_cluster.gfork_wire, gfork_mem.ppr_graph, gfork_pack.free_join, spec, app, comptime;

#insert #run app::auto(BUILD_MODE);

@spec::scenario("docgraph_rebac_and_wcoj", "sim", 4)
fn scen_docgraph_rebac_and_wcoj(ctx: spec::ScenarioCtx&) {
    var s = sim::Sim {}; sim::init_seed(s, ctx.seed, 10000);
    var dev = storage_sim::SimBlockDev {}; storage_sim::sim_dev_init(dev, 4096);
    var kv = gfork_kv::GforkKV {}; var core = gfork_core::GforkCore {};
    assert(gfork_kv::kv_open_sim(kv, core, dev, s, gfork_kv::KvConfig { ordered: false, .. }));
    var pg = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg, 8);
    let uid = (1 + (ctx.seed % 2)) as! u32;
    spec::scenario_given(ctx, "graph", "rebac_2hop_edges");
    let _, ok1 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, uid, 4, 10);
    let _, ok2 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 4, 7, 20);
    let allow_before = gfork_mem::prop_graph_rebac_allow(pg, uid, 7, 10, 20);
    spec::scenario_when(ctx, "admin", "graph", "revoke_membership");
    let _, ok_rev = gfork_mem::prop_graph_del_edge(pg, core, dev, s, uid, 4, 10);
    let allow_after = gfork_mem::prop_graph_rebac_allow(pg, uid, 7, 10, 20);
    let sym_off: i64[5] = [0, 2, 5, 8, 10];
    let sym_dst: u32[10] = [1, 2, 0, 2, 3, 0, 1, 3, 1, 2];
    let wcoj_ok = free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 3, 1) == 2 &&
                  free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 3, -1) == -2;
    let _ = spec::scenario_always(ctx, "rebac_revocation_and_wcoj_delta", ok1 && ok2 && ok_rev && allow_before && !allow_after && wcoj_ok);
    spec::scenario_sometimes(ctx, "alternate_uid_tested", uid == 2);
}

#doc"""
Flagship Vertical Pack 2 (`GforkDocGraph`): Unified Document (JSONB) + Graph (PAC + WCOJ) +
Search (PAC Inverted Index) over ONE crash-atomic `O_DIRECT` `GforkCore` WAL + real TCP wire
(`OP_DOC_*`, `OP_GRAPH_*`, `OP_SEARCH_*`) & Connect-JSON HTTP adapter, verified across 5x `SIGKILL`.
"""

fn open_docgraph_store(db_path: const u8[:], kv: gfork_kv::GforkKV&, core: gfork_core::GforkCore&,
                       dev: storage_sim::DirectIoRing&, s: sim::Sim&) -> bool {
    let dir_s = fs::dir(db_path);
    if dir_s.len > 0 { let _ = fs::make_dirs(dir_s); }
    let existed = file_exists(db_path);
    let cfg = gfork_kv::KvConfig {
        n_shards:       1,
        durability:     gfork_kv::Durability.QuorumSync,
        ordered:        false,
        tamper_evident: false,
        wal_zone_bytes: 524288,
        disk_cap_bytes: 4194304,
    };
    return gfork_kv::kv_open_direct(kv, core, dev, s, cfg, dir_s, db_path, !existed);
}

fn run_server(db_path: const u8[:]) {
    var s = sim::Sim {};
    sim::init_seed(s, 1, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    assert(open_docgraph_store(db_path, kv, core, dev, s));
    defer storage_sim::direct_close(dev);
    let ls, ok_l = tcp::listen("127.0.0.1", 0);
    assert(ok_l);
    defer { let _ = tcp::close(ls); }
    let port, ok_p = tcp::local_port(ls);
    assert(ok_p && port > 0);
    print("READY ", port);
    flush_stdout();
    loop {
        let conn, ok_a = tcp::accept(ls, 5000);
        if !ok_a { continue; }
        gfork_wire::serve_connection(kv, core, dev, s, conn);
    }
}

fn tcp_rpc(conn: i64, op: u8, req_id: u32, key: const u8[:], val: const u8[:],
           st_out: u8&, lsn_out: u64&, out: u8[>..]&) -> bool {
    var req: u8[>..] = [];
    gfork_wire::encode_req(op, req_id, key, val, req);
    if !tcp::send(conn, req[..]) { return false; }
    var rx: u8[>..] = [];
    var chunk: u8[>..] = [];
    var rid: u32 = 0;
    var boff: i64 = 0;
    var blen: i64 = 0;
    loop {
        var pos: i64 = 0;
        if gfork_wire::decode_resp(rx[..], pos, st_out, rid, lsn_out, boff, blen) {
            out.clear();
            if blen > 0 { out.append(rx[boff..boff + blen]); }
            return rid == req_id;
        }
        chunk.clear();
        let nr = tcp::recv(conn, chunk);
        if nr <= 0 { return false; }
        rx.append(chunk[..]);
    }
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

fn verify_connect_json_local(db_path: const u8[:]) {
    var s = sim::Sim {};
    sim::init_seed(s, 7, 10000);
    var dev = storage_sim::DirectIoRing {};
    var kv = gfork_kv::GforkKV {};
    var core = gfork_core::GforkCore {};
    assert(open_docgraph_store(db_path, kv, core, dev, s));
    defer storage_sim::direct_close(dev);

    var status: i64 = 0;
    var resp: u8[>..] = [];
    assert(gfork_wire::doc_graph_connect_json(
        kv, core, dev, s, "/gfork.doc.v1.DocGraphService/PutDoc",
        "{\"id\":\"paper:1\",\"doc\":{\"title\":\"Gfork GraphRAG\",\"score\":42,\"note\":null}}",
        status, resp));
    assert(status == 200 && find_bytes(resp[..], "\"ok\":true") >= 0);

    // Explicit `null` field returns 200 with `"value":null`; missing field returns 404!
    assert(gfork_wire::doc_graph_connect_json(
        kv, core, dev, s, "/gfork.doc.v1.DocGraphService/GetDoc",
        "{\"id\":\"paper:1\",\"path\":\"note\"}", status, resp));
    assert(status == 200 && find_bytes(resp[..], "\"value\":null") >= 0);
    assert(gfork_wire::doc_graph_connect_json(
        kv, core, dev, s, "/gfork.doc.v1.DocGraphService/GetDoc",
        "{\"id\":\"paper:1\",\"path\":\"nonexistent\"}", status, resp));
    assert(status == 404 && find_bytes(resp[..], "\"found\":false") >= 0);

    // Seed graph triangle (10-20, 20-30, 10-30) & search postings, then verify Connect-JSON WCOJ + Search!
    var st: u8 = 0; var lsn: u64 = 0; var raw: u8[>..] = [];
    var e9: u8[9] = [0; 9];
    e9[8] = 1;
    binary::put_u32le(e9[..], 0, 10); binary::put_u32le(e9[..], 4, 20);
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_EDGE, "cite", e9[..], st, lsn, raw) && st == gfork_wire::ST_OK);
    binary::put_u32le(e9[..], 0, 20); binary::put_u32le(e9[..], 4, 30);
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_EDGE, "cite", e9[..], st, lsn, raw) && st == gfork_wire::ST_OK);
    binary::put_u32le(e9[..], 0, 10); binary::put_u32le(e9[..], 4, 30);
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_GRAPH_EDGE, "cite", e9[..], st, lsn, raw) && st == gfork_wire::ST_OK);

    assert(gfork_wire::doc_graph_connect_json(
        kv, core, dev, s, "/gfork.doc.v1.DocGraphService/Wcoj",
        "{\"graph\":\"cite\",\"u\":10,\"v\":20}", status, resp));
    assert(status == 200 && find_bytes(resp[..], "\"nodes\":[30]") >= 0);

    var sdoc: u8[>..] = [];
    binary::write_u32le(sdoc, 30);
    sdoc.append("Gfork WCOJ GraphRAG durable engine");
    assert(gfork_wire::doc_graph_wire_call(kv, core, dev, s, gfork_wire::OP_SEARCH_INDEX, "docs", sdoc[..], st, lsn, raw) && st == gfork_wire::ST_OK);
    assert(gfork_wire::doc_graph_connect_json(
        kv, core, dev, s, "/gfork.doc.v1.DocGraphService/Search",
        "{\"index\":\"docs\",\"query\":\"gfork graphrag\"}", status, resp));
    assert(status == 200 && find_bytes(resp[..], "\"docs\":[30]") >= 0);

    // Stage 53C (`53C-GRAPH-JTMS-V3`): Incremental `triangle_delta_edge` + 2-hop ReBAC `prop_graph_rebac_allow`!
    let eu: u32[5] = [0, 1, 0, 1, 2];
    let ev: u32[5] = [1, 2, 2, 3, 3];
    var o_off: i64[>..] = []; var o_dst: u32[>..] = [];
    free_join::build_oriented_csr(4, eu[..], ev[..], o_off, o_dst);
    let base_tri = free_join::triangle_count_wcoj(o_off[..], o_dst[..]);
    assert(base_tri == 2); // {0,1,2} and {1,2,3}
    // Symmetric sorted CSR for delta-triangle when adding/removing edge (0, 3): common nbrs {1, 2} -> +2 / -2!
    let sym_off: i64[5] = [0, 2, 5, 8, 10];
    let sym_dst: u32[10] = [1, 2, 0, 2, 3, 0, 1, 3, 1, 2];
    let dt_add = free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 3, 1);
    let dt_del = free_join::triangle_delta_edge(sym_off[..], sym_dst[..], 0, 3, -1);
    let eu2: u32[6] = [0, 1, 0, 1, 2, 0];
    let ev2: u32[6] = [1, 2, 2, 3, 3, 3];
    free_join::build_oriented_csr(4, eu2[..], ev2[..], o_off, o_dst);
    assert(dt_add == 2 && dt_del == -2 && free_join::triangle_count_wcoj(o_off[..], o_dst[..]) == base_tri + dt_add);

    // 2-hop ReBAC authorization over durable `PropGraph` (user=1 --MEMBER(10)--> group=2 --READ(20)--> doc=3)!
    var pg = gfork_mem::PropGraph {};
    gfork_mem::prop_graph_init(pg, 4);
    let _, ok_e1 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 1, 2, 10);
    let _, ok_e2 = gfork_mem::prop_graph_put_edge(pg, core, dev, s, 2, 3, 20);
    assert(ok_e1 && ok_e2);
    assert(gfork_mem::prop_graph_rebac_allow(pg, 1, 3, 10, 20));
    assert(!gfork_mem::prop_graph_rebac_allow(pg, 0, 3, 10, 20));
    gfork_mem::prop_graph_compact_cold(pg);
    assert(gfork_mem::prop_graph_rebac_allow(pg, 1, 3, 10, 20));
    // Live revoke (uncompacted tombstone) MUST deny immediately!
    let _, ok_rev = gfork_mem::prop_graph_del_edge(pg, core, dev, s, 1, 2, 10);
    assert(ok_rev && !gfork_mem::prop_graph_rebac_allow(pg, 1, 3, 10, 20));
}

fn main() {
    let av = args();
    if av.len >= 3 && av[1] == "--serve" {
        run_server(av[2]);
        return;
    }

    var td: u8[>..] = []; let ok_td = temp_dir(td);
    assert(ok_td);
    let base_dir = str(td[..], "/gfork_demo6_", pid(), "_", clock_ns());
    let _ = fs::make_dirs(base_dir[..]);
    let local_db = str(base_dir[..], "/connect.gforkkv");
    let kill_db = str(base_dir[..], "/sigkill5.gforkkv");
    defer {
        let _ = delete_file(local_db[..]);
        let _ = delete_file(kill_db[..]);
        let _ = delete_dir(base_dir[..]);
    }

    // 1. Connect-JSON HTTP adapter + null/missing + WCOJ + Search verification.
    verify_connect_json_local(local_db[..]);

    // 2. Real TCP + real O_DIRECT + 5x real SIGKILL crash-recovery closure!
    let self_bin: const u8[:] = av[0][..];
    var gbin: u8[>..] = [];
    let is_jit = ends_with(self_bin, ".goose") || find_bytes(self_bin, "goose.exe") >= 0 || ends_with(self_bin, "/goose") || ends_with(self_bin, "\\goose") || self_bin == "goose";
    if is_jit { resolve_goose_bin(gbin); }
    var req_id: u32 = 1;
    var st: u8 = 0;
    var lsn: u64 = 0;
    var out: u8[>..] = [];

    for round in 0..5 {
        var sp_a: (const u8[:])[>..] = [];
        if is_jit {
            sp_a.push(gbin[..]); sp_a.push("examples/demo6_doc_graph_search.goose"); sp_a.push("--");
        } else { sp_a.push(self_bin); }
        sp_a.push("--serve"); sp_a.push(kill_db[..]);
        let child, ok_sp = proc::spawn(sp_a[..]);
        defer { let _ = proc::kill(child); }
        assert(ok_sp);
        let port = wait_ready_port(child);
        assert(port > 0);
        let conn, ok_c = tcp::connect("127.0.0.1", port, 3000);
        assert(ok_c);
        defer { let _ = tcp::close(conn); }

        // Verify all prior rounds' committed docs, edges, WCOJ & search postings survived the SIGKILL!
        for prev in 0..round {
            let pk = str("doc:", prev);
            assert(tcp_rpc(conn, gfork_wire::OP_DOC_GET, req_id, pk[..], "round", st, lsn, out));
            req_id += 1;
            assert(st == gfork_wire::ST_OK);
            let want_r = str(prev);
            assert(out[..] == want_r[..]);
        }

        // Commit this round's document (with type-drift on `val`: i64 on even rounds, string on odd rounds + explicit `null`!),
        // graph triangle edge `(1, 2, 100 + round)`, and GraphRAG search posting!
        let dk = str("doc:", round);
        let dj = if (round & 1) == 0 {
            str("{\"round\":", round, ",\"val\":", round * 10, ",\"opt\":null}")
        } else {
            str("{\"round\":", round, ",\"val\":\"drift_", round, "\",\"opt\":true}")
        };
        assert(tcp_rpc(conn, gfork_wire::OP_DOC_PUT, req_id, dk[..], dj[..], st, lsn, out) && st == gfork_wire::ST_OK);
        req_id += 1;
        // Patch `doc:0` on round 2 to verify RFC 7396 JSONB merge patch durability across SIGKILL!
        if round == 2 {
            assert(tcp_rpc(conn, gfork_wire::OP_DOC_PATCH, req_id, "doc:0", "{\"patched\":99}", st, lsn, out) && st == gfork_wire::ST_OK);
            req_id += 1;
        }
        // Add triangle edges `(1, 100+round)` and `(2, 100+round)` so `WCOJ(1, 2)` grows by +1 every round!
        let node_id = (100 + round) as! u32;
        var e9: u8[9] = [0; 9]; e9[8] = 1;
        binary::put_u32le(e9[..], 0, 1); binary::put_u32le(e9[..], 4, node_id);
        assert(tcp_rpc(conn, gfork_wire::OP_GRAPH_EDGE, req_id, "kg", e9[..], st, lsn, out) && st == gfork_wire::ST_OK);
        req_id += 1;
        binary::put_u32le(e9[..], 0, 2); binary::put_u32le(e9[..], 4, node_id);
        assert(tcp_rpc(conn, gfork_wire::OP_GRAPH_EDGE, req_id, "kg", e9[..], st, lsn, out) && st == gfork_wire::ST_OK);
        req_id += 1;
        // Index GraphRAG text for `node_id`.
        var sdoc: u8[>..] = [];
        binary::write_u32le(sdoc, node_id);
        format(sdoc, "gfork graphrag round", round, " wcoj");
        assert(tcp_rpc(conn, gfork_wire::OP_SEARCH_INDEX, req_id, "rag", sdoc[..], st, lsn, out) && st == gfork_wire::ST_OK);
        req_id += 1;

        let _ = tcp::close(conn);
        // `defer` issues hard SIGKILL / TerminateProcess right after commit acknowledgement!
    }

    // Final post-5x-SIGKILL boot & full GraphRAG + WCOJ + null/missing/type-drift verification!
    var sp_f: (const u8[:])[>..] = [];
    if is_jit { sp_f.push(gbin[..]); sp_f.push("examples/demo6_doc_graph_search.goose"); sp_f.push("--"); } else { sp_f.push(self_bin); }
    sp_f.push("--serve"); sp_f.push(kill_db[..]);
    let final_srv, ok_fs = proc::spawn(sp_f[..]);
    defer { let _ = proc::kill(final_srv); }
    assert(ok_fs);
    let fport = wait_ready_port(final_srv);
    assert(fport > 0);
    let fc, ok_fc = tcp::connect("127.0.0.1", fport, 3000);
    assert(ok_fc);
    defer { let _ = tcp::close(fc); }

    // Verify null vs missing vs type-drift vs patch survived all 5 SIGKILLs!
    assert(tcp_rpc(fc, gfork_wire::OP_DOC_GET, req_id, "doc:0", "opt", st, lsn, out) && st == gfork_wire::ST_OK && out[..] == "null");
    req_id += 1;
    assert(tcp_rpc(fc, gfork_wire::OP_DOC_GET, req_id, "doc:0", "missing_key", st, lsn, out) && st == gfork_wire::ST_NOT_FOUND);
    req_id += 1;
    assert(tcp_rpc(fc, gfork_wire::OP_DOC_GET, req_id, "doc:0", "patched", st, lsn, out) && st == gfork_wire::ST_OK && out[..] == "99");
    req_id += 1;
    assert(tcp_rpc(fc, gfork_wire::OP_DOC_GET, req_id, "doc:1", "val", st, lsn, out) && st == gfork_wire::ST_OK && out[..] == "\"drift_1\"");
    req_id += 1;
    assert(tcp_rpc(fc, gfork_wire::OP_DOC_GET, req_id, "doc:4", "val", st, lsn, out) && st == gfork_wire::ST_OK && out[..] == "40");
    req_id += 1;

    // Verify live WCOJ common neighbors of (1, 2) == [100, 101, 102, 103, 104]!
    var wq: u8[12] = [0; 12];
    binary::put_u32le(wq[..], 0, 2);
    binary::put_u32le(wq[..], 4, 1);
    binary::put_u32le(wq[..], 8, 2);
    assert(tcp_rpc(fc, gfork_wire::OP_GRAPH_WCOJ, req_id, "kg", wq[..], st, lsn, out) && st == gfork_wire::ST_OK);
    req_id += 1;
    assert(out.len == 20);
    for i in 0..5 { assert(binary::u32le(out[..], i * 4) == (100 + i) as! u32); }

    // Verify GraphRAG lexical search returns all 5 nodes [100..104] AND targeted round3 returns [103]!
    assert(tcp_rpc(fc, gfork_wire::OP_SEARCH_QUERY, req_id, "rag", "gfork graphrag wcoj", st, lsn, out) && st == gfork_wire::ST_OK && out.len == 20);
    req_id += 1;
    assert(tcp_rpc(fc, gfork_wire::OP_SEARCH_QUERY, req_id, "rag", "graphrag round3", st, lsn, out) && st == gfork_wire::ST_OK && out.len == 4 && binary::u32le(out[..], 0) == 103);

    #if !BUILD_RELEASE { assert(::spec_run_scenarios()); }
    print("demo6_doc_graph_search: PASS (O_DIRECT + TCP + Connect-JSON + WCOJ + GraphRAG + 5x SIGKILL)");
}
